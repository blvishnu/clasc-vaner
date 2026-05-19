#include "../include/Vehicle.h"
#include "../include/crypto_utils.h"

using namespace std;
using namespace core;
using namespace B256_56;
using namespace SECP256K1;

Vehicle::Vehicle(csprng *rng)
{
  RNG = rng;
  RIDi="VEHICL001";
  BIG_zero(xi);
  BIG_zero(ui);
}

void Vehicle::generateSecrets()
{
    cout << "\n================ VEHICLE SECRET GENERATION ================\n";

    

    BIG order;

    for(int i=0;i<NLEN_B256_56;i++)
    {
        order[i] = CURVE_Order[i];
    }

    // xi generation
    BIG_randomnum(xi, order, RNG);

    cout << "\nPermanent Secret xi = ";
    BIG_output(xi);

    // ui generation
    BIG_randomnum(ui, order, RNG);

    cout << "\nTemporary Secret ui = ";
    BIG_output(ui);

    // Generator Point P
    ECP P;

    ECP_generator(&P);

    // Xi = xi * P
    Xi = P;

    ECP_mul(&Xi, xi);

    cout << "\n\nPublic Commitment Xi = ";
    ECP_output(&Xi);

    // Ui = ui * P
    Ui = P;

    ECP_mul(&Ui, ui);

    cout << "\n\nPublic Commitment Ui = ";
    ECP_output(&Ui);

    cout << "\n";
}

void Vehicle::showPublicValues()
{
    cout << "\nVehicle stores:\n";

    cout << "\nSecret Values:\n";
    cout << "xi and ui kept secret\n";

    cout << "\nPublic Values:\n";

    cout << "Xi = ";
    ECP_output(&Xi);

    cout << "\nUi = ";
    ECP_output(&Ui);

    cout << "\n";
}
string Vehicle::getRID()
{
    return RIDi;
}

ECP Vehicle::getPublicXi()
{
    return Xi;
}

void Vehicle::storePartialKey(
    string pid,
    B256_56::BIG ppk,
    SECP256K1::ECP riPoint,
    SECP256K1::ECP yiPoint,
    string ati
)
{
    PIDi = pid;

    B256_56::BIG_copy(PPKi, ppk);

    Ri = riPoint;

    Yi = yiPoint;

    ATi = ati;

    cout << "\nVehicle stored partial private key values.\n";
}
void Vehicle::generateFullPrivateKey()
{
    BIG_copy(SSK_xi, xi);

    BIG_copy(SSK_PPKi, PPKi);

    cout << "\n========== FULL PRIVATE KEY GENERATION ==========\n";

    cout << "\nSSKi = (xi , PPKi)\n";

    cout << "\nxi = ";
    BIG_output(SSK_xi);

    cout << "\n\nPPKi = ";
    BIG_output(SSK_PPKi);

    cout << "\n\nVehicle stored full private key.\n";
}
void Vehicle::generatePublicKey()
{
    PK_Xi = Xi;

    PK_Yi = Yi;

    cout << "\n========== PUBLIC KEY GENERATION ==========\n";

    cout << "\nPKi = (Xi , Yi)\n";

    cout << "\nXi = ";
    ECP_output(&PK_Xi);

    cout << "\n\nYi = ";
    ECP_output(&PK_Yi);

    cout << "\n\nVehicle uses unique:\n";

    cout << "\nPIDi = " << PIDi;

    cout << "\n\nSKi = (xi , PPKi)";

    cout << "\n\nPKi = (Xi , Yi)";

    cout << "\n\nUi = ";
    ECP_output(&Ui);

    cout << "\n\nui = ";
    BIG_output(ui);

    cout << endl;
}
void Vehicle::onlineSigncryption(
    string PIDr,
    ECP Xr,
    ECP Yr
)
{
    cout << "\n========== ONLINE SIGNCRYPTION ==========\n";

    cout << "\nReceiver PIDr = " << PIDr << endl;

    cout << "\nReceiver Public Key PKr = (Xr , Yr)\n";

    cout << "\nXr = ";
    ECP_output(&Xr);

    cout << "\n\nYr = ";
    ECP_output(&Yr);

    /*
        Ki = ui(Xr + Yr)
    */

    ECP temp = Xr;

    ECP_add(&temp, &Yr);

    Ki = temp;

    ECP_mul(&Ki, ui);

    cout << "\n\nKi = ui(Xr + Yr)\n";

    ECP_output(&Ki);

    /*
        ei = H2(Ki, PIDr, PKr)
    */

    string data = pointToString(Ki)
                + PIDr
                + pointToString(Xr)
                + pointToString(Yr);

    hashToBIG(data, ei);

    cout << "\n\nei = H2(Ki, PIDr, PKr)\n";

    BIG_output(ei);

    cout << "\n\nVehicle stored Ki and ei.\n";
}
void Vehicle::onlineSigncryptMessage(
    string message
)
{
    cout << "\n========== ONLINE SIGNCRYPTION ==========\n";

    /*
        Timestamp
    */

    Ti = get_timestamp();

    cout << "\nTimestamp Ti = "
         << Ti << endl;

    /*
        ci = mi XOR ei
    */

    string ei_string =
    BIGToString(ei);

    ci =
    xorStrings(message, ei_string);
    ci = stringToHex(ci);
    cout << "\nMessage mi = "
         << message << endl;

    cout << "\nei used:\n";

    BIG_output(ei);

    cout << "\n\nEncrypted ci = mi XOR ei\n";

    cout << ci;

    /*
        h3i = H3(
                mi,
                Ti,
                Ui,
                PIDi,
                PKi,
                ei,
                ATi
              )
    */

    string h3_input =
        ci
        + pointToString(Ui)
        + PIDi
        + pointToString(PK_Xi)
        + pointToString(PK_Yi)
        + BIGToString(ei)
        + ATi
        + to_string(Ti);
   cout << "\nSIGN H3 INPUT:\n"
     << h3_input << endl;
    hashToBIG(
        h3_input,
        h3i
    );

    cout << "\n\nh3i = H3(...)\n";

    BIG_output(h3i);

    /*
        Print used values
    */

    cout << "\n\nUi:\n";

    ECP_output(&Ui);

    cout << "\n\nPIDi = "
         << PIDi;

    cout << "\n\nPKi:\n";

    cout << "\nXi:\n";

    ECP_output(&PK_Xi);

    cout << "\n\nYi:\n";

    ECP_output(&PK_Yi);

    cout << "\n\nATi = "
         << ATi;

    cout << "\n\nTi = "
         << Ti << endl;

    /*
        Zi =
        ui +
        (xi + PPKi) * h3i mod p
    */

    BIG order;

    for(int i=0;i<NLEN_B256_56;i++)
    {
        order[i] =
        SECP256K1::CURVE_Order[i];
    }

    BIG temp1;
    BIG temp2;

    BIG_modadd(
        temp1,
        xi,
        PPKi,
        order
    );

    BIG_modmul(
        temp2,
        temp1,
        h3i,
        order
    );

    BIG_modadd(
        Zi,
        ui,
        temp2,
        order
    );

    cout << "\nZi = ui + (xi+PPKi)h3i mod p\n";

    BIG_output(Zi);

    /*
        Ciphertext
    */

    cout << "\n\nCiphertext sigmai = "
         << "(Ui , ci , Zi)\n";

    cout << "\nUi:\n";

    ECP_output(&Ui);

    cout << "\n\nci:\n";

    for(char c : ci)
    {
        printf("%02X",
        (unsigned char)c);
    }

    cout << "\n\nZi:\n";

    BIG_output(Zi);

    /*
        Send to RSU
    */

    cout << "\n\nVehicle sends:\n";

    cout << "\nsigmai";

    cout << "\nmi = "
         << message;

    cout << "\nTi = "
         << Ti;

    cout << "\nPIDi = "
         << PIDi;

    cout << "\nATi = "
         << ATi;

    cout << "\n\nPKi:\n";

    ECP_output(&PK_Xi);

    cout << "\n";

    ECP_output(&PK_Yi);

    cout << "\n\nNearby RSU received and stored values.\n";
}
void Vehicle::unsigncrypt(
    ECP senderUi,
    string sender_ci,
    BIG sender_Zi,
    string senderPID,
    ECP senderXi,
    ECP senderYi,
    string senderATi,
    long senderTi
)
{
    cout << "\n========== UNSIGNCRYPTION ==========\n";

    /*
        Ki = (xr + PPKr)Ui
    */

    BIG order;

    for(int i=0;i<NLEN_B256_56;i++)
    {
        order[i] =
        SECP256K1::CURVE_Order[i];
    }

    BIG receiver_secret;

    BIG_modadd(
        receiver_secret,
        xi,
        PPKi,
        order
    );

    ECP regeneratedKi =
    senderUi;

    ECP_mul(
        &regeneratedKi,
        receiver_secret
    );

    cout << "\nKi = (xr + PPKr)Ui\n";

    ECP_output(&regeneratedKi);

    /*
        ei = H2(Ki, PIDr, PKr)
    */

    cout << "\n\nReceiver PIDr = "
         << PIDi;

    cout << "\n\nReceiver PKr:\n";

    cout << "\nXr:\n";

    ECP_output(&PK_Xi);

    cout << "\n\nYr:\n";

    ECP_output(&PK_Yi);

    string h2_input =
        pointToString(regeneratedKi)
        + PIDi
        + pointToString(PK_Xi)
        + pointToString(PK_Yi);

    BIG regenerated_ei;

    hashToBIG(
        h2_input,
        regenerated_ei
    );

    cout << "\n\nei = H2(Ki, PIDr, PKr)\n";

    BIG_output(regenerated_ei);

    /*
        Recover message

        mi = ci XOR ei
    */

    string ei_string =
    BIGToString(regenerated_ei);

    string recovered_message =
    xorStrings(
        sender_ci,
        ei_string
    );

    cout << "\n\nRecovered Message mi:\n";

    cout << recovered_message
         << endl;

    /*
        h3i regeneration
    */

    string h3_input =
        sender_ci
        + pointToString(senderUi)
        + senderPID
        + pointToString(senderXi)
        + pointToString(senderYi)
        + BIGToString(regenerated_ei)
        + senderATi
        + to_string(senderTi);

    BIG regenerated_h3i;

    hashToBIG(
        h3_input,
        regenerated_h3i
    );
    cout << "\n\nregenerated h3i = H3(...)\n";

BIG_output(regenerated_h3i);

    /*
        Verify

        Zi*P == Ui + h3i(Xi+Yi)
    */
    ECP generatorPoint;

ECP_generator(&generatorPoint);

    ECP left= generatorPoint;

    ECP_mul(
        &left,
        sender_Zi
    );

    ECP temp =
    senderXi;

    ECP_add(
        &temp,
        &senderYi
    );

    ECP_mul(
        &temp,
        regenerated_h3i
    );

    ECP right =
    senderUi;

    ECP_add(
        &right,
        &temp
    );

    cout << "\n\nVerification:\n";

    cout << "\nLeft = Zi*P\n";

    ECP_output(&left);

    cout << "\n\nRight = Ui + h3i(Xi+Yi)\n";

    ECP_output(&right);

    if(ECP_equals(&left, &right))
    {
        cout << "\n\nSIGNATURE VALID\n";
    }
    else
    {
        cout << "\n\nSIGNATURE INVALID\n";
    }
}
ECP Vehicle::getUi()
{
    return Ui;
}

string Vehicle::getCi() const
{
    return ci;
}

void Vehicle::getZi(BIG z)
{
    BIG_copy (z,Zi);
}

string Vehicle::getPID()
{
    return PIDi;
}

ECP Vehicle::getPKXi()
{
    return PK_Xi;
}

ECP Vehicle::getPKYi()
{
    return PK_Yi;
}

string Vehicle::getATi()
{
    return ATi;
}

long Vehicle::getTi()
{
    return Ti;
}
ECP Vehicle::getXi()
{
    return Xi;
}

ECP Vehicle::getYi()
{
    return Yi;
}
