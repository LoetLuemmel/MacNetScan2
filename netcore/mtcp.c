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
#include <Files.h>							/* the event log */
#include <Events.h>							/* TickCount */
#include <Script.h>							/* smSystemScript */
#include <GestaltEqu.h>							/* is this OT's .IPP or the real MacTCP? */
#include <Folders.h>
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

#define kMT_TCPBuf	8192L							/* as AppleBridge's daemon: with MacTCP's minimum, 4096, the Duo hung
														   on the first server that speaks first (OpenSSH's banner, 2026-11-22) */
#define kMT_UDPBuf	8192L
#define kMT_OpenSecs	2								/* asked of MacTCP for one connection attempt */
#define kMT_KillTicks	120L							/* ...which OT's .IPP ignores (2026-11-22): we end it then */
#define kMT_RealKill	1800L							/* real MacTCP: a safety net it never reaches (it ends after ~3 s) */
#define kMT_KillGap		10L								/* at most one forced release per 10 ticks */
#define kMT_RelPause	20L								/* real MacTCP: a slot rests 1/3 s after each release */
#define kMT_CoolTicks	60L								/* a released slot rests 1 s before its next stream */

static short			gMTRef = 0;
static MTTCPpb			gMTProbe[MT_SLOTS];				/* the asynchronous open of each slot: must stay put */
static unsigned long	gMTStream[MT_SLOTS];			/* created once per slot, reused after each abort */
static Ptr				gMTBuf[MT_SLOTS];
static unsigned long	gMTUdp = 0;
static Ptr				gMTUdpBuf = NULL;
static MTUDPpb			gMTRead;						/* the outstanding asynchronous UDPRead */
static Boolean			gMTReading = false;
static long				gMTStart[MT_SLOTS];				/* ticks: when the slot's open was issued */
static Boolean			gMTOpen[MT_SLOTS];				/* the open succeeded and the connection is not aborted yet */
static Boolean			gMTSeen[MT_SLOTS];				/* this open's outcome has been logged */
static long				gMTCool[MT_SLOTS];				/* ticks: a released slot rests until then */
static long				gMTLastKill = 0;				/* ticks: the last forced release, for spacing */
/* Real MacTCP (PowerBook Duo 230, 2026-11-22) ends an unanswered open by itself after ~190 ticks with -23015, and
   froze the machine a few seconds after every TCPAbort or TCPRelease into an open still waiting for ARP - three
   builds, three hard freezes, the last one with this log showing nothing else happening. OT's .IPP instead keeps
   such an open pending for minutes and takes a release without complaint. So the forced release is OT's only. */
static Boolean			gMTCompat = false;

/* ---- the event log ----
   The PowerBook Duo 230 froze hard twice under the first sweep (2026-11-21/22) and left nothing behind: MacTCP keeps
   no log, and the bridge dies with the machine. So the MacTCP path writes its own, "MacNetScan MT Log" in the
   Preferences folder: one line per outcome (slot, host, port, error, ticks) and one before every TCPAbort, flushed to
   the disk before each abort and every 16 lines - what reached the disk survives the next freeze. 600 lines at most. */

static short			gLogRef = 0;
static short			gLogVol = 0;
static short			gLogLines = 0;

static void LNum(char *b, short *o, long v)
{
	char t[12];
	short i = 0;
	unsigned long u;
	if (v < 0) { b[(*o)++] = '-'; u = (unsigned long) -v; } else u = (unsigned long) v;
	do { t[i++] = (char) ('0' + (u % 10)); u /= 10; } while (u > 0);
	while (i > 0) b[(*o)++] = t[--i];
	b[(*o)++] = ' ';
}

static void MTLog(const char *tag, long a, long b, long c, long d, long e, Boolean flush)
{
	char line[96];
	short o = 0;
	long n;
	if (gLogRef == 0 || gLogLines >= 4000) return;			/* the 3f hang came after ~400 lines */
	while (*tag) line[o++] = *tag++;
	line[o++] = ' ';
	LNum(line, &o, a); LNum(line, &o, b); LNum(line, &o, c); LNum(line, &o, d); LNum(line, &o, e);
	line[o - 1] = 13;
	n = o;
	FSWrite(gLogRef, &n, line);
	gLogLines++;
	/* "go" lines (one per attempt) are flushed only every 8th: a flush per line on the Duo's disk starved the
	   bridge (build 3f, 2026-11-22). Outcomes and everything else are flushed at once. */
	if (flush || (gLogLines & 7) == 0) FlushVol(NULL, gLogVol);
}

static void MTLogOpen(void)
{
	long dirID;
	FSSpec spec;
	if (gLogRef) return;
	if (FindFolder(kOnSystemDisk, kPreferencesFolderType, kDontCreateFolder, &gLogVol, &dirID) != noErr) return;
	FSMakeFSSpec(gLogVol, dirID, "\pMacNetScan MT Log", &spec);
	FSpDelete(&spec);
	if (FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript) != noErr) return;
	if (FSpOpenDF(&spec, fsRdWrPerm, &gLogRef) != noErr) { gLogRef = 0; return; }
	gLogLines = 0;
	MTLog("start slots/secs/ot", MT_SLOTS, kMT_OpenSecs, gMTCompat, 0, 0, true);
}

void MT_LogNote(const char *tag, long a, long b)
{
	MTLog(tag, a, b, 0, 0, TickCount(), true);
}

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
	for (k = 0; k < MT_SLOTS; k++) {
		gMTStream[k] = 0; gMTBuf[k] = NULL; gMTProbe[k].ioResult = 0; gMTOpen[k] = false; gMTSeen[k] = true;
		gMTCool[k] = 0;
	}
	{ long resp; gMTCompat = (Boolean) (Gestalt('otan', &resp) == noErr); }
	MTLogOpen();
	MTZero(&pb, sizeof(pb));
	err = MTSync(&pb, kMT_ipctlGetAddr);
	if (err != noErr) return err;
	*localIP = pb.ourAddress;
	*netmask = (unsigned long) pb.ourNetMask;
	return noErr;
}

/* A finished attempt's stream goes back whole, the way AppleBridge's daemon has run MacTCP on this Duo for days:
   create, open, release - never a second open on the same stream. Reusing the stream after a failed open was the
   one thing left in build 3e (no abort, no release of a pending open) when the Duo froze again ~20 s into a sweep. */
static void MTRelease(short k)
{
	MTTCPpb pb;
	if (gMTStream[k] == 0 || gMTProbe[k].ioResult > 0) return;
	MTZero(&pb, sizeof(pb));
	pb.stream = gMTStream[k];
	MTLog("rel", k, 0, 0, 0, TickCount(), true);			/* written BEFORE the call: if it never returns, this is last */
	MTSync(&pb, kMT_TCPRelease);							/* closes a connected one with a reset, too */
	DisposePtr(gMTBuf[k]);
	gMTStream[k] = 0; gMTBuf[k] = NULL; gMTOpen[k] = false;
	if (!gMTCompat) gMTCool[k] = TickCount() + kMT_RelPause;	/* give real MacTCP time to tidy up the stream */
}

/* End an attempt MacTCP will not end: release the whole stream (TCPRelease ends a pending open and hands the
   receive buffer back), never TCPAbort-and-reopen on it - that, at hundreds a minute, is what froze the Duo. The
   slot gets a fresh stream after kMT_CoolTicks. */
static void MTKill(short k)
{
	MTTCPpb pb;
	MTLog("release", k, gMTProbe[k].cs.open.remoteHost & 255, gMTProbe[k].cs.open.remotePort, 0, TickCount(), true);
	MTZero(&pb, sizeof(pb));
	pb.stream = gMTStream[k];
	MTSync(&pb, kMT_TCPRelease);
	if (gMTProbe[k].ioResult <= 0) DisposePtr(gMTBuf[k]);	/* still held: 4 KB left to the driver, not freed */
	MTLog("released", k, gMTProbe[k].ioResult, 0, 0, TickCount(), true);
	gMTStream[k] = 0; gMTBuf[k] = NULL; gMTOpen[k] = false;
	gMTLastKill = TickCount();
	gMTCool[k] = gMTLastKill + kMT_CoolTicks;
}

void MT_Shutdown(void)
{
	MTTCPpb pb;
	MTUDPpb up;
	short k;
	long until;
	if (gMTRef == 0) return;
	/* a pending open's parameter block lives in this application's globals: MacTCP must let go of all of them
	   before the streams are released and the application quits, or it completes into freed memory */
	if (gMTCompat)
		for (k = 0; k < MT_SLOTS; k++)
			if (gMTStream[k] && gMTProbe[k].ioResult > 0) MTKill(k);	/* OT's .IPP: a release ends the attempt */
	until = TickCount() + 300L;						/* real MacTCP ends its own after ~190 ticks: wait for it */
	for (k = 0; k < MT_SLOTS; k++)
		while (gMTProbe[k].ioResult > 0 && TickCount() < until) {}
	for (k = 0; k < MT_SLOTS; k++)
		if (gMTStream[k]) {
			if (gMTProbe[k].ioResult > 0) continue;			/* still held by the driver: leave it alone */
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
	if (gLogRef) { MTLog("end", 0, 0, 0, 0, TickCount(), true); FSClose(gLogRef); FlushVol(NULL, gLogVol); gLogRef = 0; }
}

/* ---- TCP probes ---- */

Boolean MT_ProbeStart(short k, unsigned long ip, unsigned short port)
{
	MTTCPpb pb;
	MTTCPpb *p;
	if (k < 0 || k >= MT_SLOTS || gMTRef == 0) return false;
	if (!MT_ProbeFree(k)) return false;					/* the last attempt has not let go yet, or resting */
	if (!gMTSeen[k]) MT_ProbeResult(k);					/* an outcome nobody looked at: logged first */
	MTRelease(k);											/* the last attempt's stream, if any: one stream per attempt */
	{
		gMTBuf[k] = NewPtr(kMT_TCPBuf);
		if (gMTBuf[k] == NULL) return false;
		MTZero(&pb, sizeof(pb));
		pb.cs.create.rcvBuff = gMTBuf[k];
		pb.cs.create.rcvBuffLen = kMT_TCPBuf;
		MTLog("cre", k, 0, 0, 0, TickCount(), true);
		if (MTSync(&pb, kMT_TCPCreate) != noErr) { DisposePtr(gMTBuf[k]); gMTBuf[k] = NULL; return false; }
		gMTStream[k] = pb.stream;
	}
	p = &gMTProbe[k];
	MTZero(p, sizeof(*p));
	p->ioCRefNum = gMTRef;
	p->csCode = kMT_TCPActiveOpen;
	p->stream = gMTStream[k];
	/* MacTCP's timers decide, never an abort: a TCPAbort into an open still waiting for ARP, at hundreds a minute,
	   is what the first two MacTCP builds did - and what froze the Duo. So the attempt runs out by itself. */
	p->cs.open.ulpTimeoutValue = kMT_OpenSecs;
	p->cs.open.ulpTimeoutAction = 1;						/* abort */
	p->cs.open.validityFlags = (signed char) 0xC0;			/* timeoutValue + timeoutAction are set */
	p->cs.open.commandTimeoutValue = kMT_OpenSecs;
	p->cs.open.remoteHost = ip;
	p->cs.open.remotePort = port;
	p->ioResult = 1;
	gMTStart[k] = TickCount();
	gMTOpen[k] = false;
	gMTSeen[k] = false;
	MTLog("open", k, ip & 255, port, 0, TickCount(), true);
	if (PBControlAsync((ParmBlkPtr) p) != noErr) { p->ioResult = 0; gMTSeen[k] = true; MTLog("issue-failed", k, ip & 255, port, 0, 0, true); return false; }
	return true;
}

short MT_ProbeResult(short k)
{
	short r;
	long el;
	if (k < 0 || k >= MT_SLOTS) return -2;
	r = gMTProbe[k].ioResult;
	if (r > 0) return 1;
	el = TickCount() - gMTStart[k];
	if (!gMTSeen[k]) {
		gMTSeen[k] = true;
		if (r == noErr) gMTOpen[k] = true;
		MTLog("res", k, gMTProbe[k].cs.open.remoteHost & 255, gMTProbe[k].cs.open.remotePort, r, el, true);
	}
	if (r == noErr) return 0;
	/* refused (the host is up) or no answer: a reset comes back at once, MacTCP's own timeout after kMT_OpenSecs;
	   the codes for an unreachable destination (-23033 ipDestDeadErr, -23037 ipRouteErr) and a timeout
	   (-23016 commandTimeout) count as no answer whatever the time */
	if (r == -23033 || r == -23037 || r == -23016) return -2;
	return (el < kMT_OpenSecs * 45L) ? -1 : -2;
}

Boolean MT_ProbeFree(short k)
{
	long now = TickCount();
	if (k < 0 || k >= MT_SLOTS) return false;
	if (gMTProbe[k].ioResult > 0) {
		if (gMTStream[k] && now - gMTStart[k] > (gMTCompat ? kMT_KillTicks : kMT_RealKill)
			&& now - gMTLastKill >= kMT_KillGap) MTKill(k);
		return false;
	}
	return (Boolean) (now >= gMTCool[k]);
}

void MT_ProbeEnd(short k)
{
	if (k < 0 || k >= MT_SLOTS || gMTStream[k] == 0) return;
	if (gMTProbe[k].ioResult > 0) return;					/* still opening: MacTCP ends it on its own timer */
	if (!gMTSeen[k]) MT_ProbeResult(k);					/* log the outcome before acting on it */
	if (gMTOpen[k]) MTLog("close", k, gMTProbe[k].cs.open.remoteHost & 255, gMTProbe[k].cs.open.remotePort, 0, TickCount(), true);
	MTRelease(k);											/* finished either way: the stream goes back */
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
