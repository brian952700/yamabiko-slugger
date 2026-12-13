# Reporting a security problem

Please report it privately first: use **"Report a vulnerability"** under this
repository's *Security* tab (GitHub's private vulnerability reporting). That
opens a conversation only the maintainers can see. Do not open a public issue
for something that could be used against people running the software.

What helps: the version (`-version` on any command prints it, with the wire
protocol it speaks), what you did, what happened, and what you expected. A
packet capture or a failing test is the best report there is.

## What counts

- Anything that lets someone without the password read, alter or inject
  traffic, make a server answer a probe, or tell a tunnel's traffic from
  noise when obfuscation is on.
- Anything that lets a client of a server act as another client, or reach
  addresses it is not assigned.
- A crash or unbounded use of memory or time that a remote party can cause,
  with or without the password.
- On the client: anything that lets another program or a web page on the same
  machine drive it, or that leaves traffic outside the tunnel that the
  configuration says goes inside.

`THREAT-MODEL.md` lists what the design defends and what it knowingly does
not; a report that one of the stated defences does not hold is exactly what
this file is for. `PROTOCOL.md` specifies the wire, for reviewing the
cryptography without reading the code. Neither has been reviewed by anyone
outside the project: reviews are welcome, public or private.

## What to expect

An answer within a week. A fix, or a reason why not, before any public
discussion; credit in the changelog if you want it.
