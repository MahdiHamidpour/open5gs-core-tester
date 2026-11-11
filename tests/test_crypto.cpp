// Known-answer tests for the security primitives.
#include "core/Crypto.h"
#include "core/Bytes.h"
#include <cstdio>
using bytes::fromHex; using bytes::toHex;
static int fails = 0;
static void eq(const char *name, const QByteArray &got, const char *exp)
{
    bool ok = got == fromHex(exp);
    printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
    if (!ok) { printf("   got %s\n   exp %s\n", qPrintable(toHex(got)), exp); ++fails; }
}
int main()
{
    // FIPS-197 Appendix C.1
    eq("AES-128", crypto::aes128(fromHex("000102030405060708090a0b0c0d0e0f"), fromHex("00112233445566778899aabbccddeeff")),
       "69c4e0d86a7b0430d8cdb78070b4c55a");
    // TS 35.208 test set 1
    QByteArray k = fromHex("465b5ce8b199b49faa5f0a2ee238a6bc"), rand = fromHex("23553cbe9637a89d218ae64dae47bf35");
    QByteArray opc = crypto::opcFromOp(k, fromHex("cdc202d5123e20f62b6d676ac72cb318"));
    eq("Milenage OPc", opc, "cd63cb71954a9f4e48a5994e37a02baf");
    auto m = crypto::milenage(k, opc, rand, fromHex("ff9bb4d0b607"), fromHex("b9b9"));
    eq("Milenage f1", m.macA, "4a9ffac354dfafb3");
    eq("Milenage f1*", m.macS, "01cfaf9ec4e871e9");
    eq("Milenage f2", m.res, "a54211d5e3ba50bf");
    eq("Milenage f3", m.ck, "b40ba9a3c58b2a05bbf0d987b21bf8cb");
    eq("Milenage f4", m.ik, "f769bcd751044604127672711c6d3441");
    eq("Milenage f5", m.ak, "aa689c648370");
    eq("Milenage f5*", m.akStar, "451e8beca43b");
    // RFC 4231 test case 2
    eq("HMAC-SHA256", crypto::hmacSha256("Jefe", "what do ya want for nothing?"),
       "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    // TS 33.401 C.2.1 128-EIA2 test set 1 (bit length 58 is not octet aligned, so use set 2: 64 bits)
    eq("128-EIA2 set 2", crypto::nasMac(2, fromHex("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x1a, 1,
                                        fromHex("484583d5afe082ae")), "b93787e6");
    // TS 33.401 C.1.1 128-EEA2 test set 1
    eq("128-EEA2 set 1", crypto::nasCipher(2, fromHex("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x15, 1,
                                           fromHex("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0")),
       "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78");
    printf("%s\n", fails ? "FAILED" : "ALL PASSED");
    return fails;
}
