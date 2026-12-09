/* mtcp.h - MacNetScan 3: the MacTCP path of the network engine.

   MacNetScan 2 spoke only Open Transport, and on a Mac without it (a PowerBook Duo 230 on System 7.5 with MacTCP,
   2026-11-21) it could do nothing - worse, its AppleTalk tab bombed with error 11, because an OT call was made with
   no OT present. These calls are the sweep's needs, nothing more: the own address, a TCP connection attempt that
   is started and then polled (never waited for), and UDP datagrams for the NetBIOS and mDNS name queries.

   mtcp.c is #included by CATView.cp, not by netcore.c: netcore.c's segment and the Application segment are both at
   the 68K 32 KB limit, CATView's has room, and a file added to the Symantec project would need the Project
   Manager's dialogs. The functions keep C linkage either way. */

#ifndef __MTCP__
#define __MTCP__

#include <Types.h>						/* Boolean */

#ifdef __cplusplus
extern "C" {
#endif

/* .IPP opened, own address and netmask read. noErr, or the driver's error (no MacTCP). */
short	MT_Init(unsigned long *localIP, unsigned long *netmask);
void	MT_Shutdown(void);

/* TCP connection attempt on probe slot k (0 .. MT_SLOTS-1). Start: false if it could not even be issued, or the
   slot's last attempt is still running. Result: 1 still pending, 0 connected (port open), -1 refused (the host is
   up), -2 no answer. Free: the slot can start again. End: close an established connection; a pending attempt is
   never aborted - MacTCP ends it on its own timer (2 s). */
#define MT_SLOTS	24
Boolean	MT_ProbeStart(short k, unsigned long ip, unsigned short port);
short	MT_ProbeResult(short k);
void	MT_ProbeEnd(short k);
Boolean	MT_ProbeFree(short k);

/* A dated line in the event log ("MacNetScan MT Log" in Preferences), flushed to disk at once. */
void	MT_LogNote(const char *tag, long a, long b);

/* One UDP stream for every name query. Poll: one datagram's length (0 if none yet), its sender in *from. */
Boolean	MT_UdpOpen(void);
Boolean	MT_UdpSend(unsigned long ip, unsigned short port, const unsigned char *data, long len);
long	MT_UdpPoll(unsigned char *buf, long max, unsigned long *from);

/* Microseconds since boot, low 32 bits: a probe's round-trip time without OTGetTimeStamp. */
unsigned long MT_Micros(void);

#ifdef __cplusplus
}
#endif

#endif
