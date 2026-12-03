// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <string>

namespace optiscan::ipc {

// Ok : réponse reçue. FailOpen : service absent, tube absent, ou erreur après connexion.
// Block : le service tourne, mais le tube reste occupé pendant tout le budget.
enum class PipeFate { Ok, FailOpen, Block };

PipeFate ScanBufferViaPipe(const wchar_t* pipeName, const std::string& jsonRequest, std::string& jsonResponse);

// 1 si cette erreur, alors que le service tourne, doit bloquer. 0 sinon.
int ClassifyPipeBusy(int serviceRunning, unsigned long error);

}
