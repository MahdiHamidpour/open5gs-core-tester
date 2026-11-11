#include "proto/S1ap.h"
#include <cstdio>
static void out(const char *n, const QByteArray &b) { printf("%s %s\n", n, b.toHex().constData()); }
int main()
{
    CoreConfig c;
    out("S1SetupRequest", s1ap::s1SetupRequest(c));
    out("Reset", s1ap::reset(c));
    out("ENBConfigurationUpdate", s1ap::enbConfigurationUpdate(c));
    out("InitialUEMessage", s1ap::initialUeMessage(c, 7, QByteArray::fromHex("0741"), s1ap::MoSignalling));
    out("InitialUEMessage-tmsi", s1ap::initialUeMessage(c, 70000, QByteArray::fromHex("c7001122"), s1ap::MoData, QByteArray::fromHex("01c0000001")));
    out("UplinkNASTransport", s1ap::uplinkNasTransport(c, 0x12345678, 70000, QByteArray(200, 'x')));
    QList<s1ap::ErabTnl> e = { {5, QByteArray::fromHex("7f000001"), 0x11223344} };
    out("ICSResponse", s1ap::initialContextSetupResponse(1, 2, e));
    out("ERABSetupResponse", s1ap::erabSetupResponse(1, 2, e));
    out("ERABReleaseResponse", s1ap::erabReleaseResponse(1, 2, {6}));
    out("ERABModifyResponse", s1ap::erabModifyResponse(1, 2));
    out("UEContextReleaseRequest", s1ap::ueContextReleaseRequest(1, 2, 20));
    out("UEContextReleaseComplete", s1ap::ueContextReleaseComplete(1, 2));
    out("UECapabilityInfoIndication", s1ap::ueCapabilityInfoIndication(1, 2, QByteArray(10, 'c')));
    out("ErrorIndication", s1ap::errorIndication(1));
    return 0;
}
