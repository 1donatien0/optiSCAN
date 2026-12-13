// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>
#include <windows.h>

namespace optiscan::ipc {

// Ok : réponse reçue. FailOpen : service absent, tube absent, ou erreur après un serveur fiable.
// Block : le service tourne, mais le tube reste occupé ou tenu par un serveur non fiable.
enum class PipeFate { Ok, FailOpen, Block };

// Contexte partagé par tous les blocs d'un même appel Scan : un seul budget de temps et des
// résultats SCM/processus réutilisés. Le budget est un plafond absolu (GetTickCount64).
struct ScanDeadline
{
    ULONGLONG deadlineTick = 0;
    bool serviceRunning = false;
    DWORD servicePid = 0;
    // Serveur déjà authentifié (PID + heure de création) : évite le snapshot à chaque bloc.
    DWORD trustedServerPid = 0;
    ULONGLONG trustedServerCreation = 0;
};

// Budget global d'un appel Scan (ms). Doit laisser le temps d'analyser au moins un bloc.
constexpr DWORD kScanBudgetMs = 3000;

ScanDeadline BeginScanDeadline();
PipeFate ScanBufferViaPipe(const wchar_t* pipeName, const std::string& jsonRequest, std::string& jsonResponse, ScanDeadline& deadline);

// 1 si cette erreur, alors que le service tourne, doit bloquer à l'échéance. 0 sinon.
int ClassifyPipeBusy(int serviceRunning, unsigned long error);

// 1 si un serveur non fiable, alors que le service tourne, doit bloquer à l'échéance.
int ClassifyUntrustedServer(int serviceRunning);

// Pause avant un nouvel essai. 50 ms si le tube n'existe pas encore, 0 sinon.
int PipeRetryDelayMs(unsigned long error);

// Temps restant avant l'échéance (ms), 0 si dépassée. Exporté pour les tests natifs.
unsigned long RemainingMs(unsigned long long nowTick, unsigned long long deadlineTick);

}
