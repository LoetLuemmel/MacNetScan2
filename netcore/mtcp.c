/* mtcp.c - MacNetScan 3: the MacTCP path of the network engine (see mtcp.h).

   MacTCP is a driver, ".IPP", spoken to with PBControl and a parameter block. Symantec C++ 7 ships no MacTCP.h,
   and Apple's from Universal Interfaces 3.4 wants MacTypes.h, which it does not have either - so the few blocks
   used here are declared below, field for field as in that MacTCP.h (2-byte 68K alignment, the compiler's
   default). Completion and notify procedures are always NULL: every asynchronous call is polled through its
   ioResult, which stays positive (1) while the driver works.

   Patterns from AppleBridge's daemon (mac/src/transport_mactcp.c), which has run MacTCP on a real SE/30 and Duo:
   TCPActiveOpen issued asynchronously and polled, so a host that never answers cannot stall the Mac. */

#include <Devices.h>						/* OpenDriver, PBControlSync, PBControlAsync */
#include <Memory.h>							/* NewPtr, DisposePtr, BlockMove */
#include <Errors.h>
#include <Timer.h>							/* Microseconds */
#include "mtcp.h"

/* ---- the MacTCP parameter blocks used here (MacTCP.h, Universal Interfaces 3.4) ---- */

enum {
	kMT_ipctlGetAddr	= 15,
	kMT_UDPCreate		= 20, kMT_UDPRead = 21, kMT_UDPBfrReturn = 22, kMT_UDPWrite = 23, kMT_UDPRelease = 24,
	kMT_TCPCreate		= 30, kMT_TCPActiveOpen = 32, kMT_TCPAbort = 39, kMT_TCPRelease = 42
};

typedef struct {								/* TCPCreatePB */
	Ptr					rcvBuff;
	unsigned long		rcvBuffLen;
	Ptr					notifyProc;
	Ptr					userDataPtr;
} MTTCPCreate;

typedef struct {								/* TCPOpenPB */
	signed char			ulpTimeoutValue;
	signed char			ulpTimeoutAction;
	signed char			validityFlags;
	signed char			commandTimeoutValue;
	unsigned long		remoteHost;
	unsigned short		remotePort;
	unsigned long		localHost;
	unsigned short		localPort;
	signed char			tosFlags;
	signed char			precedence;
	unsigned char		dontFrag;
	signed char			timeToLive;
	signed char			security;
	signed char			optionCnt;
	signed char			options[40];
	Ptr					userDataPtr;
} MTTCPOpen;

typedef struct {								/* TCPiopb */
	char				fill12[12];
	Ptr					ioCompletion;
	volatile short		ioResult;
	Ptr					ioNamePtr;
	short				ioVRefNum;
	short				ioCRefNum;
	short				csCode;
	unsigned long		stream;
	union { MTTCPCreate create; MTTCPOpen open; Ptr abortUserData; char pad[96]; } cs;
} MTTCPpb;

typedef struct {								/* UDPCreatePB */
	Ptr					rcvBuff;
	unsigned long		rcvBuffLen;
	Ptr					notifyProc;
	unsigned short		localPort;
	Ptr					userDataPtr;
	unsigned short		endingPort;
} MTUDPCreate;

typedef struct {								/* UDPSendPB */
	unsigned short		reserved;
	unsigned long		remoteHost;
	unsigned short		remotePort;
	Ptr					wdsPtr;
	unsigned char		checkSum;
	signed char			filler;
	unsigned short		sendLength;
	Ptr					userDataPtr;
	unsigned short		localPort;
} MTUDPSend;

typedef struct {								/* UDPReceivePB */
	unsigned short		timeOut;
	unsigned long		remoteHost;
	unsigned short		remotePort;
	Ptr					rcvBuff;
	unsigned short		rcvBuffLen;
	unsigned short		secondTimeStamp;
	Ptr					userDataPtr;
	unsigned long		destHost;
	unsigned short		destPort;
} MTUDPRecv;

typedef struct {								/* UDPiopb */
	char				fill12[12];
	Ptr					ioCompletion;
	volatile short		ioResult;
	Ptr					ioNamePtr;
	short				ioVRefNum;
	short				ioCRefNum;
	short				csCode;
	unsigned long		stream;
	union { MTUDPCreate create; MTUDPSend send; MTUDPRecv recv; char pad[64]; } cs;
} MTUDPpb;

typedef struct {								/* GetAddrParamBlock */
	char				fill12[12];
	Ptr					ioCompletion;
	volatile short		ioResult;
	Ptr					ioNamePtr;
	short				ioVRefNum;
	short				ioCRefNum;
	short				csCode;
	unsigned long		ourAddress;
	long				ourNetMask;
} MTAddrPb;

typedef struct { unsigned short length; Ptr ptr; } MTWds;	/* wdsEntry */

/* ---- state ---- */

#define kMT_TCPBuf	4096L							/* MacTCP's minimum receive buffer per TCP stream */
#define kMT_UDPBuf	8192L

static short			gMTRef = 0;
static MTTCPpb			gMTProbe[MT_SLOTS];				/* the asynchronous open of each slot: must stay put */
static unsigned long	gMTStream[MT_SLOTS];			/* created once per slot, reused after each abort */
static Ptr				gMTBuf[MT_SLOTS];
static unsigned long	gMTUdp = 0;
static Ptr				gMTUdpBuf = NULL;
static MTUDPpb			gMTRead;						/* the outstanding asynchronous UDPRead */
static Boolean			gMTReading = false;

static void MTZero(void *p, long n)
{
	char *c = (char *) p;
	while (n-- > 0) *c++ = 0;
}

static OSErr MTSync(void *pb, short code)
{
	((MTTCPpb *) pb)->ioCRefNum = gMTRef;
	((MTTCPpb *) pb)->csCode = code;
	return PBControlSync((ParmBlkPtr) pb);
}

/* ---- setup ---- */

short MT_Init(unsigned long *localIP, unsigned long *netmask)
{
	MTAddrPb pb;
	OSErr err;
	short k;
	if (gMTRef == 0) {
		err = OpenDriver("\p.IPP", &gMTRef);
		if (err != noErr) { gMTRef = 0; return err; }
	}
	for (k = 0; k < MT_SLOTS; k++) { gMTStream[k] = 0; gMTBuf[k] = NULL; gMTProbe[k].ioResult = 0; }
	MTZero(&pb, sizeof(pb));
	err = MTSync(&pb, kMT_ipctlGetAddr);
	if (err != noErr) return err;
	*localIP = pb.ourAddress;
	*netmask = (unsigned long) pb.ourNetMask;
	return noErr;
}

void MT_Shutdown(void)
{
	MTTCPpb pb;
	MTUDPpb up;
	short k;
	if (gMTRef == 0) return;
	for (k = 0; k < MT_SLOTS; k++)
		if (gMTStream[k]) {
			MTZero(&pb, sizeof(pb));
			pb.stream = gMTStream[k];
			MTSync(&pb, kMT_TCPRelease);					/* aborts whatever is still open, gives the buffer back */
			DisposePtr(gMTBuf[k]);
			gMTStream[k] = 0; gMTBuf[k] = NULL;
		}
	if (gMTUdp) {
		MTZero(&up, sizeof(up));
		up.stream = gMTUdp;
		MTSync(&up, kMT_UDPRelease);
		DisposePtr(gMTUdpBuf);
		gMTUdp = 0; gMTUdpBuf = NULL; gMTReading = false;
	}
	/* the .IPP driver is shared by the whole system: it stays open */
}

/* ---- TCP probes ---- */

Boolean MT_ProbeStart(short k, unsigned long ip, unsigned short port)
{
	MTTCPpb pb;
	MTTCPpb *p;
	if (k < 0 || k >= MT_SLOTS || gMTRef == 0) return false;
	if (gMTProbe[k].ioResult > 0) return false;			/* the last attempt on this slot has not let go yet */
	if (gMTStream[k] == 0) {
		gMTBuf[k] = NewPtr(kMT_TCPBuf);
		if (gMTBuf[k] == NULL) return false;
		MTZero(&pb, sizeof(pb));
		pb.cs.create.rcvBuff = gMTBuf[k];
		pb.cs.create.rcvBuffLen = kMT_TCPBuf;
		if (MTSync(&pb, kMT_TCPCreate) != noErr) { DisposePtr(gMTBuf[k]); gMTBuf[k] = NULL; return false; }
		gMTStream[k] = pb.stream;
	}
	p = &gMTProbe[k];
	MTZero(p, sizeof(*p));
	p->ioCRefNum = gMTRef;
	p->csCode = kMT_TCPActiveOpen;
	p->stream = gMTStream[k];
	p->cs.open.ulpTimeoutValue = 60;						/* the sweep's own timer decides, not MacTCP's */
	p->cs.open.ulpTimeoutAction = 1;						/* abort */
	p->cs.open.validityFlags = (signed char) 0xC0;			/* timeoutValue + timeoutAction are set */
	p->cs.open.remoteHost = ip;
	p->cs.open.remotePort = port;
	p->ioResult = 1;
	if (PBControlAsync((ParmBlkPtr) p) != noErr) { p->ioResult = 0; return false; }
	return true;
}

short MT_ProbeResult(short k)
{
	short r;
	if (k < 0 || k >= MT_SLOTS) return -1;
	r = gMTProbe[k].ioResult;
	if (r > 0) return 1;
	return (r == noErr) ? 0 : -1;
}

void MT_ProbeEnd(short k)
{
	MTTCPpb pb;
	if (k < 0 || k >= MT_SLOTS || gMTStream[k] == 0) return;
	MTZero(&pb, sizeof(pb));
	pb.stream = gMTStream[k];
	MTSync(&pb, kMT_TCPAbort);		/* open or still opening: a pending TCPActiveOpen completes with an error */
}

/* ---- UDP ---- */

static void MTArmRead(void)
{
	MTZero(&gMTRead, sizeof(gMTRead));
	gMTRead.ioCRefNum = gMTRef;
	gMTRead.csCode = kMT_UDPRead;
	gMTRead.stream = gMTUdp;
	gMTRead.cs.recv.timeOut = 2;							/* seconds; a timeout just re-arms */
	gMTRead.ioResult = 1;
	gMTReading = (PBControlAsync((ParmBlkPtr) &gMTRead) == noErr);
}

Boolean MT_UdpOpen(void)
{
	MTUDPpb pb;
	if (gMTUdp) return true;
	if (gMTRef == 0) return false;
	gMTUdpBuf = NewPtr(kMT_UDPBuf);
	if (gMTUdpBuf == NULL) return false;
	MTZero(&pb, sizeof(pb));
	pb.cs.create.rcvBuff = gMTUdpBuf;
	pb.cs.create.rcvBuffLen = kMT_UDPBuf;
	if (MTSync(&pb, kMT_UDPCreate) != noErr) { DisposePtr(gMTUdpBuf); gMTUdpBuf = NULL; return false; }
	gMTUdp = pb.stream;
	gMTReading = false;
	return true;
}

Boolean MT_UdpSend(unsigned long ip, unsigned short port, const unsigned char *data, long len)
{
	static MTWds wds[2];
	MTUDPpb pb;
	if (!MT_UdpOpen()) return false;
	wds[0].length = (unsigned short) len; wds[0].ptr = (Ptr) data;
	wds[1].length = 0; wds[1].ptr = NULL;
	MTZero(&pb, sizeof(pb));
	pb.stream = gMTUdp;
	pb.cs.send.remoteHost = ip;
	pb.cs.send.remotePort = port;
	pb.cs.send.wdsPtr = (Ptr) wds;
	pb.cs.send.checkSum = 1;
	if (MTSync(&pb, kMT_UDPWrite) != noErr) return false;
	if (!gMTReading) MTArmRead();							/* the answer will want a read waiting for it */
	return true;
}

long MT_UdpPoll(unsigned char *buf, long max, unsigned long *from)
{
	MTUDPpb ret;
	long n = 0;
	short r;
	if (gMTUdp == 0) return 0;
	if (!gMTReading) { MTArmRead(); return 0; }
	r = gMTRead.ioResult;
	if (r > 0) return 0;									/* still waiting */
	gMTReading = false;
	if (r == noErr) {
		n = gMTRead.cs.recv.rcvBuffLen;
		if (n > max) n = max;
		BlockMove(gMTRead.cs.recv.rcvBuff, (Ptr) buf, n);
		if (from) *from = gMTRead.cs.recv.remoteHost;
		MTZero(&ret, sizeof(ret));							/* the driver's buffer goes back before the next read */
		ret.stream = gMTUdp;
		ret.cs.recv.rcvBuff = gMTRead.cs.recv.rcvBuff;
		MTSync(&ret, kMT_UDPBfrReturn);
	}
	MTArmRead();
	return n;
}

/* ---- time ---- */

unsigned long MT_Micros(void)
{
	UnsignedWide t;
	Microseconds(&t);
	return t.lo;
}
