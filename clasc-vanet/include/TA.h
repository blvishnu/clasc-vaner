#ifndef TA_H
#define TA_H

#include "common.h"
class Vehicle;
class TA
{
private:
   int k;              // security parameter
  B256_56:: BIG t;              // master secret key
   SECP256K1::ECP Tpub;        // public key

public:
    TA();

    void systemInitialization();

    void showPublicParameters();

  SECP256K1:: ECP getPublicKey();
  void generatePartialPrivateKey(Vehicle &v);
};

#endif
