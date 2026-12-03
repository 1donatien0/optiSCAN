// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>

namespace optiscan::ipc {

// Ok : réponse reçue. FailOpen : service absent, tube absent, ou erreur après un serveur fiable.
// Block : le service tourne, mais le tube reste occupé ou tenu par un serveur non fiable.
enum class PipeFate { Ok, FailOpen, Block };

PipeFate ScanBufferViaPipe(const wchar_t* pipeName, const std::string& jsonRequest, std::string& jsonResponse);

// 1 si cette erreur, alors que le service tourne, doit bloquer à l'échéance. 0 sinon.
int ClassifyPipeBusy(int serviceRunning, unsigned long error);

// 1 si un serveur non fiable, alors que le service tourne, doit bloquer à l'échéance.
int ClassifyUntrustedServer(int serviceRunning);

// Pause avant un nouvel essai. 50 ms si le tube n'existe pas encore, 0 sinon.
int PipeRetryDelayMs(unsigned long error);

}
