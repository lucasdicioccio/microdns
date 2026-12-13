# Revision history for microdns

## 0.3.0.0 -- 2026-12-13

* Wildcard records (RFC 4592): a leftmost `*` label is accepted in zone files
  (`A *.tun.example.com. 192.0.2.1`) and in registration subzones, and answers
  any name below it that has no records of its own.
* Names in lookups compare case-insensitively with or without a trailing dot.
* `POST /register/a` stores the address as given; it used to store it with its
  octets reversed (1.2.3.4 answered as 4.3.2.1). A `cabal test` suite covers it.
* `--webBindAddress` and `--dnsBindAddress` (both commands) choose the address
  the web API and the DNS socket bind to: a literal address such as
  `127.0.0.1` or `::1`, or `*4`, `*6`, `*`. The default stays `*4` (every
  IPv4 address), as before.
* SOA and NS for each zone apex (`--dnsApex` and every `microdns:apex`): new
  `NS` and `SOA` zone-file records, else synthesised ones (NS: the apex itself;
  SOA: the first NS as primary, `hostmaster.<apex>` as contact).
* A name inside a zone with no records answers NXDOMAIN instead of NOERROR;
  negative answers (NXDOMAIN, and NOERROR with no records) carry the zone's SOA
  in the authority section.

## 0.1.0.0 -- YYYY-mm-dd

* First version. Released on an unsuspecting world.
