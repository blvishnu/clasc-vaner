#include "TA.h"
#include "../include/Vehicle.h"
#include "../include/crypto_utils.h"

#include <vector>
using namespace std;
csprng RNG;
int main()
{
    char raw[100];

    octet seed = {0,sizeof(raw),raw};

    time_t seedtime = time(NULL);

    OCT_jint(&seed, seedtime, 4);

    RAND_seed(&RNG, seed.len, seed.val);
    TA ta;

    ta.systemInitialization();

    ta.showPublicParameters();
    Vehicle receiver(&RNG);
    receiver.generateSecrets();

    ta.generatePartialPrivateKey(receiver);

    receiver.generateFullPrivateKey();

    receiver.generatePublicKey();
    vector<Vehicle*> vehicles;

    int totalVehicles = 3;

    for(int i=0;i<totalVehicles;i++)
    {
         Vehicle* v = new Vehicle(&RNG);
         string rid = "VEHICLE" +to_string(i+1);
       
        v->generateSecrets();

    ta.generatePartialPrivateKey(*v);

    v->generateFullPrivateKey();

    v->generatePublicKey();

    vehicles.push_back(v);
    }
 

    vector<ECP> allUi;

    vector<string> allCi;
BIG order, aggregateZ;

BIG_rcopy(
    order,
    CURVE_Order
);

BIG_zero(aggregateZ);
cout << "\nAggregate B = summation(Zi) mod p\n";
cout << BIGToString(aggregateZ) << endl;
    
    for(int i=0;i<vehicles.size();i++)
    {
        cout << "\n\n========== VEHICLE "
             << i+1
             << " SIGNCRYPTION ==========\n";

        vehicles[i]->onlineSigncryption(
            receiver.getPID(),
            receiver.getPKXi(),
            receiver.getPKYi()
        );
vehicles[i]->onlineSigncryptMessage(
    "Hello RSU"
);
BIG tempZi;
vehicles[i]->getZi(tempZi);
BIG_modadd(
    aggregateZ,
    aggregateZ,
    tempZi,
    order
);

        allUi.push_back(
            vehicles[i]->getUi()
        );

        allCi.push_back(
            vehicles[i]->getCi()
        );
}
cout << "\n========== AGGREGATE SIGNCRYPTION ==========\n";
BIG B;
BIG_zero(B);

cout << "\nAggregate B = summation(Zi) mod p\n";

BIG_output(aggregateZ);

cout << "\n\nsigma^agg = ({Ui,Ci}i=1 to n , B)\n";
for(int i=0;i<allUi.size();i++)
    {
        cout << "\n\nVehicle "
             << i+1;

        cout << "\nUi:\n";

        ECP_output(&allUi[i]);

        cout << "\n\nci:\n";

        cout << allCi[i];
    }

cout << "\n\nB:\n";

BIG_output(aggregateZ);

cout << "\n\nRSU forwards aggregate signcryption to AS\n";
for(int i=0;i<vehicles.size();i++)
{
    cout << "\n\n===== VEHICLE "
         << i+1
         << " INDIVIDUAL VERIFY =====\n";

    // LEFT = Zi * P

    ECP left_i;

    ECP_generator(&left_i);

    BIG zi;
    BIG_zero(zi);
    vehicles[i]->getZi(zi);

    ECP_mul(
        &left_i,
        zi
    );

    cout << "\nLEFT = Zi * P\n";

    ECP_output(&left_i);

    // h3 recompute

     ECP tempUi2 = vehicles[i]->getUi();
ECP tempXi2 = vehicles[i]->getPKXi();
ECP tempYi2 = vehicles[i]->getPKYi();
cout << "\nPID = " << vehicles[i]->getPID();

cout << "\nATi = " << vehicles[i]->getATi();

cout << "\nTi = " << vehicles[i]->getTi();

cout << "\nci = " << vehicles[i]->getCi();

cout << "\nUi = " << pointToString(tempUi2);

cout << "\nXi = " << pointToString(tempXi2);

cout << "\nYi = " << pointToString(tempYi2);

string h3_input = buildH3Input(
    tempUi2,
    vehicles[i]->getPID(),
    tempXi2,
    tempYi2,
    vehicles[i]->getCi(),
    vehicles[i]->getTi(),
    vehicles[i]->getATi()
);


    BIG h3i;

    hashToBIG(
        h3_input,
        h3i
    );

    cout << "\nVERIFY h3i:\n";

    BIG_output(h3i);

    cout << endl;

    // RIGHT = Ui + h3i(Xi+Yi)

    ECP XiPlusYi =
        vehicles[i]->getPKXi();

    ECP tempYi =
        vehicles[i]->getPKYi();

    ECP_add(
        &XiPlusYi,
        &tempYi
    );

    ECP_mul(
        &XiPlusYi,
        h3i
    );

    ECP right_i =
        vehicles[i]->getUi();

    ECP_add(
        &right_i,
        &XiPlusYi
    );

    cout << "\nRIGHT = Ui + h3i(Xi+Yi)\n";

    ECP_output(&right_i);

    if(ECP_equals(&left_i,&right_i))
    {
        cout << "\nVALID\n";
    }
    else
    {
        cout << "\nINVALID\n";
    }
}
 cout << "\n\n========== AGGREGATE UNSIGNCRYPTION ==========\n";

    /*
        Left = B * P
    */

    ECP generatorPoint;

    ECP_generator(&generatorPoint);

    ECP left = generatorPoint;

    ECP_mul(
        &left,
        aggregateZ
    );

    cout << "\nLeft = B * P\n";
    ECP_output(&left);

    /*
        Right =
        summation Ui
        +
        summation h3i(Xi+Yi)
    */

    ECP right;

    bool first = true;

    for(int i=0;i<vehicles.size();i++)
    {
      
    ECP tempUi2 =
        vehicles[i]->getUi();

    ECP tempXi2 =
        vehicles[i]->getPKXi();

    ECP tempYi2 =
        vehicles[i]->getPKYi();
    cout << "\nPID = " << vehicles[i]->getPID();

cout << "\nATi = " << vehicles[i]->getATi();

cout << "\nTi = " << vehicles[i]->getTi();

cout << "\nci = " << vehicles[i]->getCi();

cout << "\nUi = " << pointToString(tempUi2);

cout << "\nXi = " << pointToString(tempXi2);

cout << "\nYi = " << pointToString(tempYi2);


    string verify_input = buildH3Input(
    tempUi2,
    vehicles[i]->getPID(),
     tempXi2,
    tempYi2,
    vehicles[i]->getCi(),
    vehicles[i]->getTi(),
    vehicles[i]->getATi()
);

        BIG verify_h3i;

        hashToBIG(
            verify_input,
            verify_h3i
        );
       
cout << "\nVERIFY H3 INPUT:\n" << verify_input << endl;
        ECP XiPlusYi =
            vehicles[i]->getPKXi();

        ECP tempYi =
            vehicles[i]->getPKYi();

        ECP_add(
            &XiPlusYi,
            &tempYi
        );

        ECP_mul(
            &XiPlusYi,
            verify_h3i
        );

        ECP tempUi =
            vehicles[i]->getUi();

        ECP temp =
            tempUi;

        ECP_add(
            &temp,
            &XiPlusYi
        );

        if(first)
        {
            right = temp;

            first = false;
        }
        else
        {
            ECP_add(
                &right,
                &temp
            );
        }
    }

    cout << "\n\nRight = summation Ui + summation h3i(Xi+Yi)\n";

    ECP_output(&right);

    /*
        Final Aggregate Verification
    */

    if(ECP_equals(&left,&right))
    {
        cout << "\n\nAGGREGATE SIGNATURE VALID\n";
    }
    else
    {
        cout << "\n\nAGGREGATE SIGNATURE INVALID\n";
    }
    return 0;
}
