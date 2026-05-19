#ifndef CRYPTO_UTILS_H
#define CRYPTO_UTILS_H

#include "common.h"

using namespace core;
using namespace std;

void hash_message(octet *message,
                  octet *hash);

void print_octet(const char *label,
                 octet *o);

long get_timestamp();

string pointToString(SECP256K1::ECP &P);
string hashToString(string input);

void hashToBIG(string input,
               B256_56::BIG output);

string xorStrings(string a,
                  string b);

string BIGToString(B256_56::BIG x);
string stringToHex(string input);
string buildH3Input(
    SECP256K1::ECP Ui,
    string PIDi,
    SECP256K1::ECP Xi,
    SECP256K1::ECP Yi,
    string ci,
    long Ti,
    string ATi
);
#endif
