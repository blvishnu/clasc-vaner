#ifndef VEHICLE_H
#define VEHICLE_H

#include "common.h"

using namespace std;
using namespace core;
using namespace B256_56;
using namespace SECP256K1;

class Vehicle
{
private:
    csprng *RNG;

    BIG xi;
    BIG ui;
    BIG SSK_xi;
    BIG SSK_PPKi;
    ECP Xi;
    ECP Ui;
    ECP PK_Xi;

    ECP PK_Yi;
    ECP Ki;

    BIG ei;
    string RIDi;

    string PIDi;

    BIG PPKi;

    ECP Ri;

    ECP Yi;
    string ci;

    BIG h3i;

    BIG Zi;

    long Ti;
    string ATi;

public:

    Vehicle(csprng *rng);

    void generateSecrets();

    void showPublicValues();

    string getRID();

    ECP getPublicXi();
    ECP getXi();
ECP getYi();
    void storePartialKey(
        string pid,
        B256_56::BIG ppk,
        SECP256K1::ECP r,
        SECP256K1::ECP y,
        string ati
    );
    void generateFullPrivateKey();
    void generatePublicKey();
    void onlineSigncryption(
    string PIDr,
    ECP Xr,
    ECP Yr
);
    void onlineSigncryptMessage(
    string message
);
    void unsigncrypt(
    ECP senderUi,
    string sender_ci,
    BIG sender_Zi,
    string senderPID,
    ECP senderXi,
    ECP senderYi,
    string senderATi,
    long senderTi
);
    ECP getUi();

string getCi() const;

void getZi(BIG z);

string getPID();

ECP getPKXi();

ECP getPKYi();

string getATi();

long getTi();
};

#endif
