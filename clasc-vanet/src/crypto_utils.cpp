#include "../include/crypto_utils.h"
#include <sstream>
#include <iomanip>
#include <cstdio>
#include <ctime>

using namespace core;

void hash_message(octet *message,
                  octet *hash)
{
    hash256 sha;

    HASH256_init(&sha);

    for(int i = 0; i < message->len; i++)
    {
        HASH256_process(&sha,
                        message->val[i]);
    }

    HASH256_hash(&sha,
                 (char *)hash->val);

    hash->len = 32;
}

void print_octet(const char *label,
                 octet *o)
{
    printf("%s : ", label);

    OCT_output(o);

    printf("\n");
}

long get_timestamp()
{
    return time(NULL);
}
string pointToString(SECP256K1::ECP &p)
{
    char buffer[1000];

    core::octet oct = {
        0,
        sizeof(buffer),
        buffer
    };

    SECP256K1::ECP_toOctet(&oct, &p, false);

    char hex[3];
    string result = "";

    for(int i = 0; i < oct.len; i++)
    {
        sprintf(hex, "%02x", (unsigned char)oct.val[i]);
        result += hex;
    }

    return result;
}
  
void hashToBIG(string input,
               B256_56::BIG output)
{
    core::hash256 sh;

    core::HASH256_init(&sh);

    for(char c : input)
    {
        core::HASH256_process(&sh, c);
    }

    char hash[32];

    core::HASH256_hash(&sh, hash);

    B256_56::BIG_fromBytesLen(
        output,
        (char*)hash,
        32
    );
}
string xorStrings(string a, string b)
{
    string result = "";

    for(size_t i=0;i<a.size();i++)
    {
        char c =
        a[i] ^ b[i % b.size()];

        result += c;
    }

    return result;
}
string BIGToString(B256_56::BIG x)
{
    char buffer[1000];

    core::octet oct;

    oct.len = 0;
    oct.max = sizeof(buffer);
    oct.val = buffer;

    B256_56::BIG_toBytes(oct.val, x);

    string result = "";

    for(int i=0;i<32;i++)
    {
        result += to_string(
            (unsigned char)oct.val[i]
        );
    }

    return result;
}
string stringToHex(string input)
{
    static const char hex[] = "0123456789ABCDEF";

    string output = "";

    for(char c : input)
    {
        output += hex[(c >> 4) & 0xF];
        output += hex[c & 0xF];
    }

    return output;
}
string buildH3Input(
    SECP256K1::ECP Ui,
    string PIDi,
    SECP256K1::ECP Xi,
    SECP256K1::ECP Yi,
    string ci,
    long Ti,
    string ATi
)
{
    
    string input = "";

    input += pointToString(Ui);

    input += PIDi;

    input += pointToString(Xi);

    input += pointToString(Yi);

    input += ci;

    input += to_string(Ti);

    input += ATi;

    return input;
}
