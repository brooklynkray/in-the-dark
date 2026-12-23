#!/usr/bin/env python3
"""
fieldguide.py
-------------

In the Dark's built-in field guide: a small offline reference for the
services, scan types and ideas that come up in reconnaissance, written
to be read by a person rather than parsed by a tool.

One entry is one thing worth knowing. Each says what it is in plain
English, gives an everyday picture to hang it on, says why a tester
stops at it, and then gives the other half that most learning material
leaves out: how to lock it down, and what a defender would see. That
second half is what a client pays for, so the reports use it too.

This module is the one source for that content. `explain` prints it,
the drills in drill.py are generated from it, and report.py and
report_html.py take their "How to lock it down" lines from it, so what
you learn, what you revise and what you hand over always agree.

It is pure data plus lookups. Nothing here prints, reads a file, runs a
program or touches the network.
"""

import difflib
import re
from dataclasses import dataclass

SERVICE = "service"
SCAN = "scan"
IDEA = "idea"


@dataclass(frozen=True)
class Entry:
    """
    One thing in the guide.

    `ports` are the usual ports, most typical first. `services` are the
    names Nmap uses, which is how a scanned port finds its entry.
    `also` are other words someone might type. `mix_up` is the thing
    people most often confuse it with, and how to tell them apart.
    """

    key: str
    name: str
    kind: str
    what: str
    picture: str
    look: str
    defend: str = ""
    spot: str = ""
    mix_up: str = ""
    ports: tuple[int, ...] = ()
    udp: bool = False
    services: tuple[str, ...] = ()
    also: tuple[str, ...] = ()

    @property
    def port_label(self) -> str:
        """The typical port as people write it, e.g. '445/tcp'."""
        if not self.ports:
            return ""
        return f"{self.ports[0]}/{'udp' if self.udp else 'tcp'}"


_SERVICES = (
    Entry(
        key="ftp", name="FTP", kind=SERVICE, ports=(21,), services=("ftp",),
        also=("file transfer", "ftps"),
        what="File Transfer Protocol. Moves files to and from a server. The "
             "login and the files travel unencrypted.",
        picture="A postcard rather than a sealed letter: it arrives, but "
                "anyone handling it on the way can read it.",
        look="Whether it lets you in as 'anonymous', what is lying around "
             "inside, and whether you can upload as well as download.",
        defend="Replace it with SFTP. If it has to stay, turn off anonymous "
               "login, allow only known addresses, and keep it read-only.",
        spot="Logins as 'anonymous', and one address downloading everything.",
        mix_up="SFTP is not FTP with encryption added. It is a different "
               "protocol that runs inside SSH on port 22.",
    ),
    Entry(
        key="ssh", name="SSH", kind=SERVICE, ports=(22,), services=("ssh",),
        also=("secure shell", "sftp", "scp"),
        what="Secure Shell. An encrypted remote command line, and the usual "
             "way to manage a Linux server.",
        picture="A private, soundproof phone line straight to the machine.",
        look="Usually the door you walk through later, once you have a "
             "username and a password or key from somewhere else.",
        defend="Use keys instead of passwords, block direct root login, and "
               "limit who can reach it with a firewall or VPN.",
        spot="Bursts of failed logins in the auth log, then one that works.",
        mix_up="Telnet does the same job with no encryption at all.",
    ),
    Entry(
        key="telnet", name="Telnet", kind=SERVICE, ports=(23,), services=("telnet",),
        what="A remote command line from before encryption was normal. "
             "Everything, passwords included, is sent in the clear.",
        picture="Reading your PIN out loud on a packed train.",
        look="Default logins on routers, printers and other small devices. "
             "Anyone on the path can also read the session.",
        defend="Switch it off and use SSH. Put devices that offer nothing "
               "else on their own network segment.",
        spot="Any Telnet traffic at all is worth a question today.",
    ),
    Entry(
        key="smtp", name="SMTP", kind=SERVICE, ports=(25, 587, 465),
        services=("smtp", "submission", "smtps"), also=("mail", "email"),
        what="Simple Mail Transfer Protocol. Sends email, and passes it "
             "between mail servers.",
        picture="The postal worker who collects and carries. It delivers "
                "post, it does not hold your inbox for you.",
        look="Whether it confirms which usernames exist, and whether it "
             "will pass on mail for strangers (an open relay).",
        defend="Turn off VRFY and EXPN, refuse to relay for outsiders, and "
               "set up SPF, DKIM and DMARC for the domain.",
        spot="Long runs of VRFY or RCPT TO commands from one address.",
        mix_up="SMTP sends mail. POP3 and IMAP collect it.",
    ),
    Entry(
        key="dns", name="DNS", kind=SERVICE, ports=(53,), services=("domain", "dns"),
        also=("domain name system", "zone transfer", "axfr", "nameserver"),
        what="Domain Name System. Turns names into addresses. Everyday "
             "lookups use UDP 53, zone transfers use TCP 53.",
        picture="The contacts list on your phone: you tap a name, it dials "
                "the number.",
        look="Whether it hands over the whole zone. A zone transfer lists "
             "every host name in the domain in one go.",
        defend="Allow zone transfers only to your own secondary servers, "
               "and keep internal names off public DNS.",
        spot="AXFR requests from anything that is not a secondary server.",
        mix_up="A normal lookup asks for one name. A zone transfer asks for "
               "the entire list.",
    ),
    Entry(
        key="dhcp", name="DHCP", kind=SERVICE, ports=(67, 68), udp=True,
        services=("dhcps", "dhcpc"),
        what="Dynamic Host Configuration Protocol. Gives each device an IP "
             "address, gateway and DNS server when it joins the network.",
        picture="Hotel reception handing you a room key when you check in.",
        look="On a local network, whether a rogue server could answer first "
             "and point everybody at the wrong gateway.",
        defend="Turn on DHCP snooping so that only trusted switch ports can "
               "hand out addresses.",
        spot="Offers coming from a server you do not recognise, or one "
             "machine asking for hundreds of addresses.",
    ),
    Entry(
        key="tftp", name="TFTP", kind=SERVICE, ports=(69,), udp=True, services=("tftp",),
        what="Trivial File Transfer Protocol. A bare-bones file copy with no "
             "login at all, used for network boot and device configs.",
        picture="A cupboard with no lock. If you know what is inside and "
                "ask for it by name, it is yours.",
        look="Router and phone configuration files with guessable names, "
             "which often hold passwords. It cannot list files for you.",
        defend="Turn it off when you are not using it, and keep it on a "
               "management network only.",
        spot="Requests for many different file names in a row.",
        mix_up="FTP has logins and folders over TCP. TFTP has neither, and "
               "runs over UDP.",
    ),
    Entry(
        key="finger", name="Finger", kind=SERVICE, ports=(79,), services=("finger",),
        what="An old service that tells you who is logged in and basic "
             "details about their account.",
        picture="A chatty receptionist who tells any caller who is in today.",
        look="Valid usernames, ready to use against another login service.",
        defend="Turn it off. Nothing modern needs it.",
        spot="Any connection to it from outside.",
    ),
    Entry(
        key="http", name="HTTP", kind=SERVICE, ports=(80, 8080, 8000, 8888),
        services=("http", "http-proxy", "http-alt"),
        also=("web", "website", "gobuster", "robots.txt", "vhost"),
        what="Hypertext Transfer Protocol. Websites and web apps, without "
             "encryption.",
        picture="A shop front. The window shows what they want you to see, "
                "and there is usually a stock room round the back.",
        look="Hidden pages, old backups, admin panels, exposed .git folders "
             "and which software (and version) is running the site.",
        defend="Send everything to HTTPS, patch the app and its plugins, "
               "remove backups and .git folders, and restrict admin pages.",
        spot="A flood of 404s from one address: someone is guessing paths.",
        mix_up="HTTPS is the same thing inside an encrypted tunnel, on 443.",
    ),
    Entry(
        key="https", name="HTTPS", kind=SERVICE, ports=(443, 8443),
        services=("https", "https-alt"), also=("tls", "ssl", "certificate"),
        what="HTTP inside a TLS tunnel, so traffic is private on the way.",
        picture="The same shop, reached through a private tunnel. The walk "
                "there is hidden. The shop itself is no safer for it.",
        look="Everything you check on HTTP, plus the certificate: it often "
             "names other hosts and gives away the internal domain.",
        defend="Use TLS 1.2 or newer with a valid certificate, turn on HSTS, "
               "and patch the app behind it.",
        spot="The network sees only the tunnel, so read the web server logs.",
        mix_up="The padlock means the connection is private. It does not "
               "mean the site is honest or secure.",
    ),
    Entry(
        key="kerberos", name="Kerberos", kind=SERVICE, ports=(88,),
        services=("kerberos-sec", "kpasswd5"), also=("krb5", "kdc", "ticket"),
        what="The login system of a Windows domain. You prove who you are "
             "once and get tickets for everything else.",
        picture="A festival wristband. Show ID at the gate once, then the "
                "wristband gets you into each tent.",
        look="It says 'domain controller' louder than any other port. Its "
             "answers can also reveal which usernames are real.",
        defend="Require pre-authentication on every account, and give "
               "service accounts long random passwords (or use gMSA).",
        spot="Many failed requests for different users, or one user asking "
             "for tickets to lots of services at once.",
        mix_up="Kerberos checks who you are. LDAP is the directory that "
               "says what exists.",
    ),
    Entry(
        key="pop3", name="POP3", kind=SERVICE, ports=(110, 995),
        services=("pop3", "pop3s"),
        what="Post Office Protocol. Downloads your email to one device, and "
             "traditionally removes it from the server.",
        picture="Emptying your PO box and taking the letters home.",
        look="Somewhere to reuse a login. Mailboxes are full of passwords, "
             "links and names.",
        defend="Allow only the encrypted version on 995, and require strong "
               "passwords with lockout.",
        spot="Repeated failed logins across many mailboxes.",
        mix_up="IMAP leaves the mail on the server and keeps every device "
               "in step.",
    ),
    Entry(
        key="imap", name="IMAP", kind=SERVICE, ports=(143, 993),
        services=("imap", "imaps"),
        what="Internet Message Access Protocol. Reads email that stays on "
             "the server, so every device shows the same inbox.",
        picture="Streaming rather than downloading: watch on any screen, "
                "the film stays put.",
        look="Somewhere to reuse a login, then search the mail for "
             "passwords and names.",
        defend="Allow only the encrypted version on 993, and require strong "
               "passwords with multi-factor where you can.",
        spot="A login from a new place, followed by lots of searching.",
        mix_up="POP3 takes the mail away to one device.",
    ),
    Entry(
        key="rpcbind", name="rpcbind", kind=SERVICE, ports=(111,),
        services=("rpcbind",), also=("portmapper", "sunrpc"),
        what="The Unix port mapper. Tells callers which port each RPC "
             "service, such as NFS, is listening on.",
        picture="The board in an office lobby listing who is on each floor.",
        look="Ask it for the list. If NFS is on there, look for shared "
             "folders next.",
        defend="Block it at the firewall, and turn it off when nothing "
               "needs NFS.",
        spot="Requests for the full service list from an unknown address.",
        mix_up="MSRPC on 135 is the Windows cousin.",
    ),
    Entry(
        key="ntp", name="NTP", kind=SERVICE, ports=(123,), udp=True, services=("ntp",),
        also=("time",),
        what="Network Time Protocol. Keeps clocks in step across machines.",
        picture="The speaking clock that every machine rings up.",
        look="It can leak details about the system. Correct time also "
             "matters to you: Kerberos refuses a clock 5 minutes out.",
        defend="Turn off the old monlist feature, and answer only your own "
               "networks.",
        spot="Small requests that produce very large replies, which is how "
             "it gets abused to flood other people.",
    ),
    Entry(
        key="msrpc", name="MSRPC", kind=SERVICE, ports=(135,), services=("msrpc",),
        also=("dcom", "epmapper", "rpc"),
        what="Microsoft RPC. Windows programs use it to call functions on "
             "another machine.",
        picture="A switchboard operator: say which department you want and "
                "it gives you the extension.",
        look="A strong sign the host is Windows. It can list the services "
             "behind it, and sometimes users.",
        defend="Block it at the edge of the network, and allow it inside "
               "only where machines need it.",
        spot="One workstation making RPC calls to many others.",
        mix_up="rpcbind on 111 is the Unix cousin.",
    ),
    Entry(
        key="netbios", name="NetBIOS name service", kind=SERVICE, ports=(137,), udp=True,
        services=("netbios-ns",), also=("nbt", "nbtstat", "nbtscan"),
        what="Old Windows naming for local networks. Turns short computer "
             "names into addresses.",
        picture="Shouting 'is Dave in here?' across a room and trusting "
                "whoever says yes.",
        look="Computer names, the workgroup or domain, and who is logged on.",
        defend="Turn off NetBIOS over TCP/IP (and LLMNR) and use DNS.",
        spot="A machine that answers name requests meant for others.",
    ),
    Entry(
        key="smb", name="SMB", kind=SERVICE, ports=(445, 139),
        services=("microsoft-ds", "netbios-ssn", "smb"),
        also=("samba", "cifs", "shares", "null session"),
        what="Server Message Block. Windows file and printer sharing. Samba "
             "provides the same thing on Linux.",
        picture="The shared drive at work, which half the company can read "
                "and nobody has tidied since 2014.",
        look="Shares you can list or read with no password, writable "
             "shares, and whether message signing is required.",
        defend="Turn off SMBv1, require signing, block guest and null "
               "sessions, and never expose it to the internet.",
        spot="One account opening shares on many machines in a short time.",
        mix_up="445 is SMB directly over TCP. 139 is the older route "
               "through NetBIOS. Same service, two doors.",
    ),
    Entry(
        key="snmp", name="SNMP", kind=SERVICE, ports=(161, 162), udp=True,
        services=("snmp", "snmptrap"), also=("community string",),
        what="Simple Network Management Protocol. Reads (and can change) "
             "settings on switches, printers and servers.",
        picture="The diagnostics socket in a car. Plug in and it tells you "
                "everything, if the lock is still the factory one.",
        look="Default community strings such as 'public'. One hit can list "
             "running programs, users and network routes.",
        defend="Use SNMPv3 with a login and encryption, change the default "
               "strings, and allow only your monitoring server.",
        spot="Wrong community strings being tried, one after another.",
        mix_up="A community string is a password sent in the clear in v1 "
               "and v2c. Only v3 protects it.",
    ),
    Entry(
        key="ldap", name="LDAP", kind=SERVICE, ports=(389, 636, 3268),
        services=("ldap", "ldapssl", "globalcat", "globalcatldapssl"),
        also=("active directory", "ldaps", "directory"),
        what="Lightweight Directory Access Protocol. How you look things up "
             "in a directory such as Active Directory.",
        picture="The staff directory: names, teams, job titles, and now and "
                "then a password someone typed in the notes box.",
        look="Whether it answers without a login. Even the refusal usually "
             "tells you the domain name.",
        defend="Turn off anonymous binds, require signing and channel "
               "binding, and keep secrets out of description fields.",
        spot="One account pulling every user and group in the domain.",
        mix_up="LDAP is the directory. Kerberos is the login desk.",
    ),
    Entry(
        key="syslog", name="Syslog", kind=SERVICE, ports=(514,), udp=True,
        services=("syslog",), also=("logging",),
        what="Sends log messages from devices to a central server.",
        picture="Every shop on the street posting its CCTV to one office.",
        look="More useful to defenders. Plain UDP syslog can be read, or "
             "faked, by anyone on the path.",
        defend="Send logs over TLS, and accept them only from known devices.",
        spot="A device that suddenly goes quiet.",
    ),
    Entry(
        key="rsync", name="rsync", kind=SERVICE, ports=(873,), services=("rsync",),
        what="Copies and syncs folders between machines, often for backups.",
        picture="A removal firm that moves only the boxes that changed.",
        look="Shared 'modules' you can list and download with no login. "
             "Backups contain everything.",
        defend="Require a login on every module, limit addresses, or run it "
               "over SSH instead.",
        spot="Someone listing modules, then one very large transfer.",
    ),
    Entry(
        key="mssql", name="Microsoft SQL Server", kind=SERVICE, ports=(1433,),
        services=("ms-sql-s", "ms-sql"), also=("sql server",),
        what="Microsoft's database server.",
        picture="The filing room of a Windows business, run by someone with "
                "keys to the rest of the building.",
        look="The 'sa' account with a weak password. An admin login can go "
             "further than the data, into Windows itself.",
        defend="Use Windows logins, disable 'sa', leave xp_cmdshell off, and "
               "let only the app server connect.",
        spot="Failed 'sa' logins, or xp_cmdshell being switched on.",
        mix_up="MySQL is a different product, on 3306.",
    ),
    Entry(
        key="oracle", name="Oracle Database", kind=SERVICE, ports=(1521,),
        services=("oracle-tns", "oracle"), also=("tns",),
        what="Oracle's database, reached through a 'TNS listener'.",
        picture="A bank counter: you need the right branch name (the SID) "
                "before anyone will talk to you.",
        look="The database name, called the SID, then default accounts.",
        defend="Lock default accounts, patch the listener, and let only the "
               "app server connect.",
        spot="Lots of wrong SIDs tried against the listener.",
    ),
    Entry(
        key="nfs", name="NFS", kind=SERVICE, ports=(2049,),
        services=("nfs", "nfs_acl"), also=("network file system", "showmount"),
        what="Network File System. Shares folders between Unix and Linux "
             "machines as if they were local disks.",
        picture="A spare room with a door into the neighbour's house. Who "
                "gets in depends on the guest list, not a key.",
        look="Which folders are shared and with whom. It often trusts the "
             "user number your machine claims to be.",
        defend="Share only to named hosts, keep root_squash on, and use "
               "NFSv4 with Kerberos for anything that matters.",
        spot="A mount from an address you do not know.",
        mix_up="SMB does the same job for Windows networks.",
    ),
    Entry(
        key="mysql", name="MySQL / MariaDB", kind=SERVICE, ports=(3306,),
        services=("mysql",), also=("mariadb",),
        what="A very common database, usually sitting behind a website.",
        picture="The stock room behind the shop. Customers should never see "
                "its door.",
        look="Whether it can be reached at all, blank root passwords, and "
             "logins copied from a website's config file.",
        defend="Listen on localhost only, give each app its own limited "
               "user, and never leave root without a password.",
        spot="Connections from anywhere except the web server.",
    ),
    Entry(
        key="rdp", name="RDP", kind=SERVICE, ports=(3389,),
        services=("ms-wbt-server",), also=("remote desktop", "terminal services"),
        what="Remote Desktop Protocol. The full Windows desktop, over the "
             "network.",
        picture="Sitting down at someone's desk without being in the room.",
        look="A login screen for credentials found elsewhere. The "
             "certificate often gives you the machine name.",
        defend="Put it behind a VPN or gateway, require Network Level "
               "Authentication and multi-factor, and set account lockout.",
        spot="Failed logons (event 4625), then a success with logon type 10.",
        mix_up="WinRM gives you a command line rather than a desktop.",
    ),
    Entry(
        key="postgresql", name="PostgreSQL", kind=SERVICE, ports=(5432,),
        services=("postgresql",), also=("postgres", "psql"),
        what="A popular open source database.",
        picture="A well-run archive. It only goes wrong when somebody "
                "leaves the archivist's master key on the desk.",
        look="The default 'postgres' user with a weak password. A superuser "
             "can reach files on the server as well as the data.",
        defend="Tighten pg_hba.conf to named hosts, and never let an app "
               "log in as a superuser.",
        spot="Logins as 'postgres' from another machine.",
    ),
    Entry(
        key="vnc", name="VNC", kind=SERVICE, ports=(5900, 5901),
        services=("vnc", "vnc-http"), also=("remote screen",),
        what="Shares a screen, keyboard and mouse. Works on almost any "
             "system.",
        picture="Somebody watching over your shoulder who can also reach "
                "the mouse.",
        look="Whether it needs a password at all. Classic VNC passwords are "
             "cut to 8 characters.",
        defend="Reach it only through an SSH tunnel or VPN, and always set "
               "a password.",
        spot="Connections from outside the management network.",
        mix_up="RDP is Microsoft's own, with proper Windows logins.",
    ),
    Entry(
        key="winrm", name="WinRM", kind=SERVICE, ports=(5985, 5986),
        services=("wsman",), also=("powershell remoting", "windows remote management"),
        what="Windows Remote Management. A remote PowerShell prompt for "
             "administrators.",
        picture="What SSH is to Linux, this is to Windows.",
        look="Nothing much without a login. With an administrator's (or a "
             "Remote Management user's), it is a command line.",
        defend="Allow it only from admin machines, use HTTPS on 5986, and "
               "keep the allowed group small.",
        spot="PowerShell remoting from a machine no admin uses.",
        mix_up="Nmap often labels 5985 as plain HTTP. It is not a website.",
    ),
    Entry(
        key="redis", name="Redis", kind=SERVICE, ports=(6379,), services=("redis",),
        what="A very fast in-memory store that apps use for caches and "
             "sessions.",
        picture="The whiteboard in the kitchen: quick to use, and anyone "
                "who walks in can read it or wipe it.",
        look="Whether it answers with no password. It was designed for "
             "trusted networks only.",
        defend="Listen on localhost, keep protected mode on, and set a "
               "password or ACLs.",
        spot="CONFIG commands coming from outside the app.",
    ),
    Entry(
        key="ajp", name="AJP", kind=SERVICE, ports=(8009,), services=("ajp13", "ajp"),
        also=("tomcat", "ghostcat"),
        what="Apache JServ Protocol. How a web server talks to Tomcat "
             "behind the scenes.",
        picture="The staff corridor between the restaurant and the kitchen. "
                "Diners should never find it.",
        look="Old Tomcat versions with this exposed may allow file reading "
             "(Ghostcat, CVE-2020-1938). Check the version first.",
        defend="Turn the connector off, or bind it to localhost and set a "
               "secret. Keep Tomcat patched.",
        spot="AJP connections from anything except your own web server.",
    ),
    Entry(
        key="elasticsearch", name="Elasticsearch", kind=SERVICE, ports=(9200,),
        services=("wap-wsp", "elasticsearch"), also=("elastic", "kibana"),
        what="A search engine for large piles of data, controlled over HTTP.",
        picture="A librarian who can find anything in seconds, for whoever "
                "happens to be asking.",
        look="Whether it answers without a login. If it does, you can list "
             "and read every index.",
        defend="Turn on its built-in security, use TLS, and keep it off "
               "public addresses.",
        spot="Requests listing every index, then big reads.",
    ),
    Entry(
        key="mongodb", name="MongoDB", kind=SERVICE, ports=(27017,),
        services=("mongodb", "mongod"), also=("mongo",),
        what="A database that stores documents rather than tables.",
        picture="A filing cabinet full of folders, each laid out however "
                "its owner fancied.",
        look="Whether it needs a login. Many public leaks have been this "
             "database left open.",
        defend="Turn on access control, listen only where needed, and "
               "firewall it to the app server.",
        spot="A stranger listing the databases.",
    ),
)

_SCANS = (
    Entry(
        key="-sT", name="TCP connect scan (-sT)", kind=SCAN, also=("connect scan", "st"),
        what="Completes the full TCP handshake with each port. Works without "
             "root.",
        picture="Knocking, waiting for the door to open, saying hello, then "
                "leaving.",
        look="Your default when you are not root. Slower and easier to log "
             "than a SYN scan, but just as accurate.",
        spot="Full connections that open and close with nothing said. "
             "Applications log these.",
        mix_up="-sS never finishes the handshake.",
    ),
    Entry(
        key="-sS", name="SYN scan (-sS)", kind=SCAN,
        also=("half-open", "stealth scan", "syn scan", "ss"),
        what="Sends a SYN and reads the reply, but never completes the "
             "handshake. Needs root.",
        picture="Knocking, hearing someone coming, and walking off before "
                "they open up.",
        look="Fast and reliable. SYN/ACK back means open, RST means closed, "
             "silence means filtered.",
        spot="Lots of half-finished handshakes. The 'stealth' nickname is "
             "old: any modern IDS notices.",
        mix_up="-sT completes the handshake, which is why it needs no root.",
    ),
    Entry(
        key="-sU", name="UDP scan (-sU)", kind=SCAN, also=("udp scan", "su"),
        what="Checks UDP ports. Slow, because most open ones say nothing.",
        picture="Posting a letter with no return address and judging by "
                "whether you hear back.",
        look="Easy to skip and often worth it: SNMP, DNS and TFTP live here. "
             "An ICMP 'port unreachable' means closed.",
        spot="Bursts of ICMP 'port unreachable' messages from the target.",
        mix_up="Silence means open|filtered in UDP, but filtered in a SYN "
               "scan.",
    ),
    Entry(
        key="-sV", name="Version detection (-sV)", kind=SCAN,
        also=("version scan", "service detection", "banner grabbing", "sv"),
        what="Talks to each open port to work out which software, and which "
             "version, is really there.",
        picture="Reading the label instead of guessing from the shape of "
                "the tin.",
        look="Turns 'port 80 is open' into 'Apache 2.4.49', which you can "
             "look up. Without it, Nmap guesses from the port number.",
        spot="Odd requests in service logs that no real client would send.",
        mix_up="-O identifies the operating system, not the services.",
    ),
    Entry(
        key="-sC", name="Default scripts (-sC)", kind=SCAN,
        also=("nse", "scripts", "--script", "sc"),
        what="Runs Nmap's default set of scripts against what it finds. The "
             "same as --script=default.",
        picture="A checklist an assistant works through while you read the "
                "main results.",
        look="Confirms useful facts for you: anonymous FTP, page titles, SMB "
             "signing, certificates.",
        spot="The scripts name Nmap in their web requests unless told not "
             "to, so look for it in the logs.",
        mix_up="Default does not mean harmless. Treat it as an active scan.",
    ),
    Entry(
        key="-O", name="OS detection (-O)", kind=SCAN,
        also=("os detection", "os fingerprinting", "fingerprinting"),
        what="Guesses the operating system from small quirks in how it "
             "answers packets. Needs root.",
        picture="Placing someone's home town from their accent.",
        look="Best when Nmap has found at least one open and one closed "
             "port. Treat anything below 100% as a guess.",
        spot="A handful of strange TCP, UDP and ICMP packets in a row.",
        mix_up="-sV names the software on a port. -O names the system "
               "underneath.",
    ),
    Entry(
        key="-Pn", name="Skip host discovery (-Pn)", kind=SCAN,
        also=("no ping", "pn", "host seems down"),
        what="Skips the 'are you there?' check and scans as if the host is "
             "up.",
        picture="Going round to the house even though nobody picked up the "
                "phone.",
        look="Use it when a host you know is up shows as down. Windows "
             "firewalls often ignore pings.",
        mix_up="-sn is the reverse: check who is up, scan no ports.",
    ),
    Entry(
        key="-sn", name="Ping sweep (-sn)", kind=SCAN,
        also=("host discovery", "ping scan", "sn"),
        what="Finds which hosts are up without scanning their ports.",
        picture="Walking down the street noting which houses have lights on.",
        look="The first pass over a network range, before you pick targets.",
        spot="One address pinging, or sending ARP requests to, every "
             "neighbour in order.",
        mix_up="-Pn is the reverse: scan the ports, skip the check.",
    ),
    Entry(
        key="-T", name="Timing (-T0 to -T5)", kind=SCAN,
        also=(
            "timing", "speed", "t0", "t1", "t2", "t3", "t4", "t5",
            "-t0", "-t1", "-t2", "-t3", "-t4", "-t5",
        ),
        what="How hard Nmap pushes, from T0 (very slow) to T5 (very fast). "
             "T3 is the default.",
        picture="The speed you read a page. Go too fast and you miss words.",
        look="T4 suits a lab or a good connection. T5 can miss open ports. "
             "On fragile or live systems, slow down.",
        spot="Slow scans hide from simple rate alerts, so look at a longer "
             "window.",
    ),
    Entry(
        key="-p-", name="All ports (-p-)", kind=SCAN, also=("all ports", "65535", "-p"),
        what="Scans all 65,535 TCP ports. Without it, Nmap checks only the "
             "1,000 most common.",
        picture="Trying every door in the building, not just the ones on "
                "the ground floor.",
        look="Run it before you decide a host is empty. Services hidden on "
             "high ports are a lab favourite, and a real one.",
    ),
    Entry(
        key="-sN", name="Null, FIN and Xmas scans (-sN -sF -sX)", kind=SCAN,
        also=("null scan", "fin scan", "xmas scan", "-sf", "-sx", "xmas"),
        what="Send odd TCP flags: none, FIN only, or FIN+PSH+URG. A closed "
             "port should answer RST, an open one stays quiet.",
        picture="Sliding a blank note under the door. Only an empty house "
                "sends it back.",
        look="An exam favourite. Windows answers RST either way, so there "
             "every port looks closed.",
        spot="Flag combinations that never appear in normal traffic.",
        mix_up="An ACK scan (-sA) maps firewall rules. It cannot tell you "
               "that a port is open.",
    ),
    Entry(
        key="-sA", name="ACK scan (-sA)", kind=SCAN, also=("ack scan", "firewall mapping"),
        what="Sends ACK packets to learn which ports a firewall lets through.",
        picture="Checking which doors have a guard, not which are unlocked.",
        look="RST back means unfiltered: the packet got through. Silence "
             "means a firewall dropped it.",
        spot="ACK packets that belong to no known connection.",
        mix_up="It never reports 'open'. Use -sS for that.",
    ),
)

_IDEAS = (
    Entry(
        key="open", name="Open port", kind=IDEA, also=("open port",),
        what="A program is listening there and accepts connections.",
        picture="The shop is open and someone is behind the counter.",
        look="This is your list of things to investigate.",
        defend="Close anything nobody needs. You cannot attack a service "
               "that is not running.",
    ),
    Entry(
        key="closed", name="Closed port", kind=IDEA, also=("closed port", "rst"),
        what="The host answered, but no program is listening on that port.",
        picture="The shop is there, the lights are off, and a sign says no.",
        look="Proof that the host is up and reachable.",
        mix_up="Closed answers you. Filtered says nothing.",
    ),
    Entry(
        key="filtered", name="Filtered port", kind=IDEA, also=("filtered port", "firewall"),
        what="Nmap got no useful answer, usually because a firewall dropped "
             "the packet.",
        picture="A security guard who stares straight through you.",
        look="Something is being protected. It might be reachable from "
             "another place on the network.",
        mix_up="Closed is a clear no. Filtered is no answer.",
    ),
    Entry(
        key="open|filtered", name="Open|filtered", kind=IDEA, also=("open filtered",),
        what="Nmap cannot tell whether the port is open or a firewall "
             "swallowed the probe. Normal for UDP.",
        picture="Seen on WhatsApp, no reply. They might be busy. They might "
                "have blocked you.",
        look="Treat it as a maybe, and ask it properly with the right tool.",
    ),
    Entry(
        key="handshake", name="Three-way handshake", kind=IDEA,
        also=("tcp handshake", "syn ack", "syn/ack", "tcp"),
        what="How TCP starts a conversation: SYN, then SYN/ACK, then ACK.",
        picture="'Can you hear me?' 'Yes, can you hear me?' 'Yes.' Now talk.",
        look="Every TCP scan type is a trick played on these three steps.",
        mix_up="UDP has no handshake, which is why scanning it is guesswork.",
    ),
    Entry(
        key="enumeration", name="Enumeration", kind=IDEA, also=("enumerate",),
        what="Asking a service for detail once you know it is there: users, "
             "shares, versions, pages.",
        picture="Scanning finds the doors. Enumeration reads the names on "
                "the doorbells.",
        look="Most boxes are won here. If you are stuck, you have usually "
             "missed something here.",
        mix_up="Scanning asks 'what is open?'. Enumeration asks 'what is "
               "in it?'.",
    ),
    Entry(
        key="footprinting", name="Footprinting", kind=IDEA,
        also=("osint", "passive recon", "reconnaissance", "recon", "whois"),
        what="Learning about a target before you touch it: who owns it, its "
             "domains, its people, its technology.",
        picture="Reading the reviews and the map before you visit.",
        look="Passive means the target never sees you (WHOIS, search "
             "engines). Active means it could (a port scan).",
        defend="Search for your own organisation regularly and take down "
               "what should not be public.",
        mix_up="A port scan is active. A WHOIS lookup is passive.",
    ),
    Entry(
        key="cve", name="CVE", kind=IDEA, also=("cvss", "vulnerability"),
        what="A public ID for one known security flaw, such as "
             "CVE-2020-1938. CVSS is the score for how bad it is.",
        picture="The CVE is the crime reference number. CVSS is how serious "
                "the crime was.",
        look="A version match is a lead, not proof. Linux distributions fix "
             "flaws without changing the version number you see.",
        defend="Know what you run, and patch what is exposed first.",
    ),
    Entry(
        key="scope", name="Scope", kind=IDEA,
        also=("permission", "authorisation", "authorization", "rules of engagement"),
        what="The written list of what you may test, how, and when.",
        picture="A search warrant: one address, one date, and it does not "
                "cover next door.",
        look="Read it before the first packet, and keep it to hand. If "
             "something is not on it, you do not touch it.",
        defend="Get it signed by somebody who owns the systems, with a "
               "phone number to ring if anything falls over.",
    ),
)

ENTRIES = _SERVICES + _SCANS + _IDEAS

_BY_KEY = {entry.key: entry for entry in ENTRIES}
_BY_SERVICE = {
    name: entry for entry in _SERVICES for name in entry.services
}


def _normal(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def _build_names():
    """
    Every word that leads to an entry. Keys keep their case, because
    Nmap's flags do: -sN (null scan) and -sn (ping sweep) differ only by
    a capital letter. Everything else is matched in lower case.
    """
    names = {}
    for entry in ENTRIES:
        for name in (entry.key, entry.name, *entry.also, *entry.services):
            names.setdefault(_normal(name), entry)
    return names


_BY_NAME = _build_names()


def by_key(key: str) -> Entry | None:
    return _BY_KEY.get(key)


def for_port_number(number: int) -> list[Entry]:
    """Entries that usually use this port, those that use it first leading."""
    found = [entry for entry in _SERVICES if number in entry.ports]
    return sorted(found, key=lambda entry: entry.ports.index(number))


def for_scanned_port(port) -> Entry | None:
    """
    The entry for one scanned port (a results.PortResult), or None.

    Goes by the service Nmap named, never by the port number alone: a
    web server on port 21 is a web server. WinRM is the one exception,
    since Nmap labels its ports as plain HTTP (guidance.py does the
    same).
    """
    if port.port in (5985, 5986):
        return _BY_KEY["winrm"]
    service = (port.service or "").lower().removeprefix("ssl/")
    entry = _BY_SERVICE.get(service)
    if entry is not None and entry.key == "http" and port.tunnel == "ssl":
        return _BY_KEY["https"]
    return entry


def lookup(text: str) -> list[Entry]:
    """
    Find what someone typed: a port ("445", "445/tcp"), a service, an
    Nmap flag or an idea. Returns every match, best first, or [].
    """
    # The exact key first, before case is thrown away (-sN is not -sn).
    exact = _BY_KEY.get(text.strip())
    if exact is not None:
        return [exact]

    word = _normal(text)
    if not word:
        return []

    port = re.fullmatch(r"(?:port )?(\d{1,5})(?:/(tcp|udp))?", word, re.ASCII)
    if port and word not in _BY_NAME:
        return for_port_number(int(port.group(1)))

    entry = _BY_NAME.get(word)
    return [entry] if entry is not None else []


def suggestions(text: str, limit: int = 3) -> list[str]:
    """Names close to something lookup() didn't know, for 'did you mean'."""
    close = difflib.get_close_matches(_normal(text), list(_BY_NAME), n=limit * 3, cutoff=0.6)
    names = []
    for name in close:
        shown = _BY_NAME[name].name
        if shown not in names:
            names.append(shown)
    return names[:limit]
