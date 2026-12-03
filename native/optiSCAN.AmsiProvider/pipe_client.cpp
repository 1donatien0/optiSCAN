// SPDX-License-Identifier: GPL-3.0-or-later
// Client du tube de protection pour le fournisseur AMSI.
//
// Le fournisseur tourne dans des processus tiers : chaque appel est borné en temps, et le
// serveur est authentifié avant d'envoyer le contenu (miroir de PipeServerTrust côté .NET) :
// session 0, image optiSCAN.Host.exe ou optiSCAN.Service.exe, processus du service
// optiSCANProtection ou enfant direct de celui-ci.

#include "pipe_client.h"
#include <windows.h>
#include <tlhelp32.h>
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace optiscan::ipc {

namespace {

// Une tentative. Le service qui tourne est réessayé dans le budget kIoTimeoutMs.
constexpr DWORD kConnectTimeoutMs = 250;
// Analyse d'un contenu (clamd + YARA dans l'AppContainer) : au-delà, le contenu passe.
constexpr DWORD kIoTimeoutMs = 3000;
// Même plafond que le cadrage JSON côté .NET (ProtectionPipeJsonFraming).
constexpr size_t kMaxResponseBytes = 1024 * 1024;
constexpr wchar_t kServiceName[] = L"optiSCANProtection";

bool WaitIo(HANDLE pipe, OVERLAPPED& ov, BOOL started, DWORD& transferred)
{
    if (!started && GetLastError() != ERROR_IO_PENDING)
        return false;
    if (!GetOverlappedResultEx(pipe, &ov, &transferred, kIoTimeoutMs, FALSE))
    {
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &transferred, TRUE);
        return false;
    }
    return true;
}

bool ServiceIsRunning()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;
    bool running = false;
    SC_HANDLE service = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (service)
    {
        SERVICE_STATUS_PROCESS status{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed))
            running = status.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(scm);
    return running;
}

DWORD QueryServiceProcessId()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return 0;
    DWORD pid = 0;
    SC_HANDLE service = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (service)
    {
        SERVICE_STATUS_PROCESS status{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed))
            pid = status.dwProcessId;
        CloseServiceHandle(service);
    }
    CloseServiceHandle(scm);
    return pid;
}

DWORD QueryParentProcessId(DWORD pid)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD parent = 0;
    if (Process32FirstW(snapshot, &entry))
    {
        do
        {
            if (entry.th32ProcessID == pid)
            {
                parent = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return parent;
}

bool ImageNameIs(DWORD pid, const wchar_t* expected1, const wchar_t* expected2)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process)
        return false;
    wchar_t image[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    const BOOL ok = QueryFullProcessImageNameW(process, 0, image, &size);
    CloseHandle(process);
    if (!ok)
        return false;
    const wchar_t* name = wcsrchr(image, L'\\');
    name = name ? name + 1 : image;
    return _wcsicmp(name, expected1) == 0 || _wcsicmp(name, expected2) == 0;
}

bool ProcessCreatedAfter(DWORD child, DWORD parent)
{
    auto creation = [](DWORD pid, ULONGLONG& out) {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return false;
        FILETIME created{}, exited{}, kernel{}, user{};
        const BOOL ok = GetProcessTimes(process, &created, &exited, &kernel, &user);
        CloseHandle(process);
        out = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        return ok != FALSE;
    };
    ULONGLONG childTime = 0, parentTime = 0;
    if (!creation(child, childTime) || !creation(parent, parentTime))
        return true; // indisponible : les autres contrôles restent appliqués
    return childTime >= parentTime;
}

// Le serveur doit être le service optiSCAN ou l'hôte qu'il a lancé : un processus quelconque
// qui occuperait le nom du tube ne reçoit pas le contenu.
bool IsTrustedServer(HANDLE pipe)
{
    ULONG session = 0;
    if (!GetNamedPipeServerSessionId(pipe, &session) || session != 0)
        return false;
    ULONG serverPid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid == 0)
        return false;
    if (!ImageNameIs(serverPid, L"optiSCAN.Host.exe", L"optiSCAN.Service.exe"))
        return false;
    const DWORD servicePid = QueryServiceProcessId();
    if (servicePid == 0)
        return false;
    if (serverPid == servicePid)
        return true;
    return QueryParentProcessId(serverPid) == servicePid && ProcessCreatedAfter(serverPid, servicePid);
}

} // namespace

bool Exchange(HANDLE pipe, HANDLE event, const std::string& jsonRequest, std::string& jsonResponse)
{
    bool ok = false;
    if (event != nullptr)
    {
        DWORD mode = PIPE_READMODE_BYTE;
        SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);

        OVERLAPPED ov{};
        ov.hEvent = event;
        DWORD transferred = 0;
        BOOL started = WriteFile(pipe, jsonRequest.data(), static_cast<DWORD>(jsonRequest.size()), nullptr, &ov);
        if (WaitIo(pipe, ov, started, transferred) && transferred == jsonRequest.size())
        {
            // Lecture jusqu'à la fermeture par le serveur, bornée en taille et en temps.
            std::string response;
            std::vector<char> buffer(8192);
            for (;;)
            {
                ResetEvent(event);
                ov = OVERLAPPED{};
                ov.hEvent = event;
                transferred = 0;
                started = ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr, &ov);
                if (!WaitIo(pipe, ov, started, transferred))
                {
                    const DWORD err = GetLastError();
                    ok = (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) && !response.empty();
                    break;
                }
                if (transferred == 0)
                {
                    ok = !response.empty();
                    break;
                }
                response.append(buffer.data(), transferred);
                if (response.size() > kMaxResponseBytes)
                    break;
            }
            if (ok)
                jsonResponse.swap(response);
        }
    }

    return ok;
}

int ClassifyPipeBusy(int serviceRunning, unsigned long error)
{
    if (!serviceRunning)
        return 0;
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
        return 0;
    if (error == ERROR_PIPE_BUSY || error == ERROR_SEM_TIMEOUT)
        return 1;
    return 0;
}

int ClassifyUntrustedServer(int serviceRunning)
{
    return serviceRunning ? 1 : 0;
}

constexpr int kRetryPauseMs = 50;

int PipeRetryDelayMs(unsigned long error)
{
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
        return kRetryPauseMs;
    return 0;
}

PipeFate ScanBufferViaPipe(const wchar_t* pipeName, const std::string& jsonRequest, std::string& jsonResponse)
{
    const bool serviceUp = ServiceIsRunning();
    const ULONGLONG deadline = GetTickCount64() + kIoTimeoutMs;
    DWORD lastError = ERROR_SUCCESS;
    bool untrusted = false;

    for (;;)
    {
        const ULONGLONG now = GetTickCount64();
        if (serviceUp && now >= deadline)
            return (untrusted && ClassifyUntrustedServer(1)) || ClassifyPipeBusy(1, lastError)
                ? PipeFate::Block
                : PipeFate::FailOpen;
        const ULONGLONG left = deadline - now;
        const DWORD slice = serviceUp
            ? static_cast<DWORD>(left < kConnectTimeoutMs ? left : kConnectTimeoutMs)
            : kConnectTimeoutMs;
        if (!WaitNamedPipeW(pipeName, slice == 0 ? 1 : slice))
        {
            lastError = GetLastError();
            if (!serviceUp)
                return PipeFate::FailOpen;
            if (GetTickCount64() >= deadline)
                return ClassifyPipeBusy(1, lastError) ? PipeFate::Block : PipeFate::FailOpen;
            const int pause = PipeRetryDelayMs(lastError);
            if (pause > 0)
                Sleep(static_cast<DWORD>(pause));
            continue;
        }

        HANDLE pipe = CreateFileW(
            pipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (pipe == INVALID_HANDLE_VALUE)
        {
            lastError = GetLastError();
            if (!serviceUp)
                return PipeFate::FailOpen;
            if (GetTickCount64() >= deadline)
                return ClassifyPipeBusy(1, lastError) ? PipeFate::Block : PipeFate::FailOpen;
            const int pause = PipeRetryDelayMs(lastError);
            if (pause > 0)
                Sleep(static_cast<DWORD>(pause));
            continue;
        }

        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!IsTrustedServer(pipe))
        {
            // Service en cours, tube tenu par un autre processus : le vrai hôte peut revenir.
            if (event != nullptr)
                CloseHandle(event);
            CloseHandle(pipe);
            if (!ClassifyUntrustedServer(serviceUp ? 1 : 0))
                return PipeFate::FailOpen;
            untrusted = true;
            if (GetTickCount64() >= deadline)
                return PipeFate::Block;
            Sleep(static_cast<DWORD>(kRetryPauseMs));
            continue;
        }

        const bool ok = event != nullptr && Exchange(pipe, event, jsonRequest, jsonResponse);
        if (event != nullptr)
            CloseHandle(event);
        CloseHandle(pipe);
        // Serveur fiable : une erreur d'échange reste « non détecté ».
        return ok ? PipeFate::Ok : PipeFate::FailOpen;
    }
}

} // namespace optiscan::ipc

extern "C" __declspec(dllexport) int OptiscanClassifyPipeBusy(int serviceRunning, unsigned long error)
{
    return optiscan::ipc::ClassifyPipeBusy(serviceRunning, error);
}

extern "C" __declspec(dllexport) int OptiscanClassifyUntrustedServer(int serviceRunning)
{
    return optiscan::ipc::ClassifyUntrustedServer(serviceRunning);
}

extern "C" __declspec(dllexport) int OptiscanPipeRetryDelayMs(unsigned long error)
{
    return optiscan::ipc::PipeRetryDelayMs(error);
}
