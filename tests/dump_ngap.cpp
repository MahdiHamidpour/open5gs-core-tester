#include "proto/Ngap.h"
#include <cstdio>
static void out(const char *n, const QByteArray &b) { printf("%s %s\n", n, b.toHex().constData()); }
int main()
{
    CoreConfig c; c.sd = "010203";
    out("NGSetupRequest", ngap::ngSetupRequest(c));
    out("NGReset", ngap::ngReset(c));
    out("RANConfigurationUpdate", ngap::ranConfigurationUpdate(c));
    out("InitialUEMessage", ngap::initialUeMessage(c, 7, QByteArray::fromHex("7e004179000d0199f9070000000000000010"), ngap::MoSignalling));
    out("InitialUEMessage-tmsi", ngap::initialUeMessage(c, 7, QByteArray::fromHex("7e00"), ngap::MoData, QByteArray::fromHex("0081c0000001")));
    out("UplinkNASTransport", ngap::uplinkNasTransport(c, 0x123456789ULL, 70000, QByteArray(200, 'x')));
    QList<ngap::SessionTnl> s = { {5, QByteArray::fromHex("7f000001"), 0x11223344, 9} };
    out("ICSResponse", ngap::initialContextSetupResponse(1, 2, s));
    out("ICSResponse-empty", ngap::initialContextSetupResponse(1, 2, {}));
    out("ICSFailure", ngap::initialContextSetupFailure(1, 2, 0));
    out("PDUSetupResponse", ngap::pduSessionResourceSetupResponse(300, 2, s));
    out("PDUReleaseResponse", ngap::pduSessionResourceReleaseResponse(1, 2, {5}));
    out("UEContextReleaseRequest", ngap::ueContextReleaseRequest(1, 2, 20));
    out("UEContextReleaseComplete", ngap::ueContextReleaseComplete(1, 2));
    out("UERadioCap", ngap::ueRadioCapabilityInfoIndication(1, 2, QByteArray(10, 'c')));
    out("ErrorIndication", ngap::errorIndication(1, 2, true, 1));
    return 0;
}
