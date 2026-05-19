#include "../include/TA.h"
#include "../include/Vehicle.h"

// constructor
TA::TA()
{
    k = 256;
}

// ================= SYSTEM INITIALIZATION =================
void TA::systemInitialization()
{
    cout << "\n========== TA SYSTEM INITIALIZATION ==========\n";
   B256_56::BIG t;
 SECP256K1 :: ECP P,Tpub;
    // 1. Security parameter
    cout << "Security Parameter k : " << k << endl;

    // 2. Random generator


       int seed_time=time(NULL);
    
  

    // 3. Master secret key t
   B256_56::BIG order;
   for(int i=0;i<NLEN_B256_56;i++)
{
    order[i] = SECP256K1::CURVE_Order[i];
}
   B256_56::BIG_randomnum(t,order,&RNG);

    cout << "TA Master Secret Key t : ";
   B256_56 ::BIG_output(t);
    cout << endl;

    // 4. Generator point P
   SECP256K1::ECP_generator(&P);

    cout << "Generator Point P : ";
   SECP256K1 ::ECP_output(&P);
    cout << endl;

    // 5. Public key Tpub = t * P
    Tpub = P;
   SECP256K1::ECP_mul(&Tpub, t);

    cout << "TA Public Key Tpub : ";
    ECP_output(&Tpub);
    cout << endl;


    cout << "\n=============================================\n";
}

// ================= GET PUBLIC KEY =================
SECP256K1::ECP TA::getPublicKey()
{
    return Tpub;
}

// ================= SHOW PUBLIC PARAMETERS =================
void TA::showPublicParameters()
{
    cout << "\nPublic Parameters:\n";
    cout << "k = 256\n";
    cout << "Curve = SECP256K1\n";
    cout << "Generator = P\n";
}
void TA::generatePartialPrivateKey(Vehicle &v)
{
    cout << "\n================ PARTIAL PRIVATE KEY GENERATION ================\n";

    string RIDi = v.getRID();

    ECP Xi = v.getPublicXi();

    cout << "\nVehicle sends RIDi and Xi to TA\n";

    cout << "\nRIDi = " << RIDi << endl;

    cout << "Xi = ";
    ECP_output(&Xi);

    // lifespan
    string ATi = "2026-2030";

    cout << "\n\nAssigned Lifespan ATi = " << ATi << endl;

   

    

    int seed_time = time(NULL);


    BIG order;

    for(int i=0;i<NLEN_B256_56;i++)
    {
        order[i] = CURVE_Order[i];
    }

    BIG ri;

    BIG_randomnum(ri, order, &RNG);

    cout << "\nri = ";
    BIG_output(ri);

    // PID generation
    string temp = RIDi + ATi;

char hash[65];

hash256 sh;

HASH256_init(&sh);

for(char c : temp)
{
    HASH256_process(&sh, c);
}

HASH256_hash(&sh, hash);

string PIDi = "";

char hex[5];

for(int i=0;i<32;i++)
{
    unsigned char val =
        RIDi[i % RIDi.size()] ^ hash[i];

    sprintf(hex,"%02X",val);

    PIDi += hex;
}

    cout << "\n\nPIDi = " << PIDi << endl;

    // Ri = ri*P
    ECP P;

    ECP_generator(&P);

    ECP Ri = P;

    ECP_mul(&Ri, ri);

    cout << "\nRi = ";

    ECP_output(&Ri);

    // h1
    BIG h1;

    BIG_randomnum(h1, order, &RNG);

    cout << "\n\nh1 = ";

    BIG_output(h1);

    // temp = t*h1
    BIG tempBig;

    BIG_modmul(tempBig, t, h1, order);

    // PPKi = ri + temp mod p
    BIG PPKi;

    BIG_modadd(PPKi, ri, tempBig, order);

    cout << "\n\nPPKi = ";

    BIG_output(PPKi);

    // Yi
    ECP Yi = P;

    ECP_mul(&Yi, PPKi);

    cout << "\n\nYi = ";

    ECP_output(&Yi);

    // send to vehicle
    v.storePartialKey(
        PIDi,
        PPKi,
        Ri,
        Yi,
        ATi
    );

    cout << "\n\nTA sent PIDi,PPKi,Ri,Yi,ATi to Vehicle\n";

    RAND_clean(&RNG);
}
