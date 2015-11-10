Howdy. I use this wiki for random notes.

Apple TV (4th Generation)

nmap: 

`Host: 192.168.1.155 (Apple-TV.attlocal.net)	Status: Up`
`Host: 192.168.1.155 (Apple-TV.attlocal.net)	Ports: 5000/open/tcp//upnp?///, 7000/open/tcp//afs3-fileserver?///, 7100/open/tcp//http//Apple AirPlay httpd/, 62078/open/tcp//tcpwrapped///	Ignored State: closed (996)`

`Nmap scan report for Apple-TV.attlocal.net (192.168.1.155)`
`Host is up (0.12s latency).`
`Not shown: 996 closed ports`
`PORT      STATE SERVICE          VERSION`
`5000/tcp  open  upnp?`
`7000/tcp  open  afs3-fileserver?`
`7100/tcp  open  http             Apple AirPlay httpd`
`62078/tcp open  tcpwrapped`
`2 services unrecognized despite returning data. If you know the service/version, please submit the following fingerprints at http://www.insecure.org/cgi-bin/servicefp-submit.cgi :`
`==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)==============`
`SF-Port5000-TCP:V=6.47%I=7%D=11/9%Time=56417A04%P=x86_64-apple-darwin14.3.`
`SF:0%r(GetRequest,45,"HTTP/1\.1\x20404\x20Not\x20Found\r\nContent-Length:\`
`SF:x200\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(RTSPRequest,9B,"RTSP/1\.`
`SF:0\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20RECORD,\x20PAUSE,\x`

`SF:20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x20SET_PARAMETER,\x`
`SF:20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(HTTPOp`
`SF:tions,9B,"HTTP/1\.1\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20R`
`SF:ECORD,\x20PAUSE,\x20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x`
`SF:20SET_PARAMETER,\x20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\`
`SF:r\n\r\n")%r(FourOhFourRequest,45,"HTTP/1\.1\x20404\x20Not\x20Found\r\nC`
`SF:ontent-Length:\x200\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(SIPOption`
`SF:s,AD,"RTSP/1\.0\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20RECOR`
`SF:D,\x20PAUSE,\x20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x20SE`
`SF:T_PARAMETER,\x20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\r\nC`
`SF:Seq:\x2042\x20OPTIONS\r\n\r\n");`
`==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)==============`
`SF-Port7000-TCP:V=6.47%I=7%D=11/9%Time=56417A13%P=x86_64-apple-darwin14.3.`
`SF:0%r(GetRequest,45,"HTTP/1\.1\x20404\x20Not\x20Found\r\nContent-Length:\`
`SF:x200\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(HTTPOptions,9B,"HTTP/1\.`
`SF:1\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20RECORD,\x20PAUSE,\x`
`SF:20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x20SET_PARAMETER,\x`
`SF:20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(RTSPRe`
`SF:quest,9B,"RTSP/1\.0\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20R`
`SF:ECORD,\x20PAUSE,\x20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x`
`SF:20SET_PARAMETER,\x20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\`
`SF:r\n\r\n")%r(FourOhFourRequest,45,"HTTP/1\.1\x20404\x20Not\x20Found\r\nC`
`SF:ontent-Length:\x200\r\nServer:\x20AirTunes/265\.5\r\n\r\n")%r(SIPOption`
`SF:s,AD,"RTSP/1\.0\x20200\x20OK\r\nPublic:\x20ANNOUNCE,\x20SETUP,\x20RECOR`
`SF:D,\x20PAUSE,\x20FLUSH,\x20TEARDOWN,\x20OPTIONS,\x20GET_PARAMETER,\x20SE`
`SF:T_PARAMETER,\x20POST,\x20GET,\x20PUT\r\nServer:\x20AirTunes/265\.5\r\nC`
`SF:Seq:\x2042\x20OPTIONS\r\n\r\n");`
`Service Info: Device: media device`

