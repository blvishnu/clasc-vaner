#ifndef COMMON_H
#define COMMON_H

// ================= STANDARD LIBRARIES =================
#include <iostream>
#include <ctime>
#include <cstring>

// ================= MIRACL CORE =================
#include "core.h"
#include "big_B256_56.h"
// ================= SECP256K1 CONFIG =================
#include "ecp_SECP256K1.h"

// ================= MIRACL NAMESPACE =================
using namespace std;
using namespace core;

// ================= GLOBAL CONSTANTS =================
#define HASH_SIZE 32
#define KEY_SIZE 256
extern csprng RNG;
#endif
