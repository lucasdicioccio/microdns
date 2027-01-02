# Revision history for microdns

## Unreleased

* DNS over TCP, off by default: with `--dnsTcp` microdns listens on TCP on the
  DNS port as well as UDP, with the two-byte length framing of RFC 1035/7766,
  several messages per connection, an idle timeout (`--dnsTcpIdleTimeout`, 10
  seconds) and a cap on open connections (`--dnsTcpMaxConnections`, 64).
  Without `--dnsTcp` no TCP socket is opened for DNS, and microdns refuses to
  start when given one of the two limits.
* UDP answers larger than the query allows (512 bytes, or the EDNS size up to
  1232) are truncated with the TC bit set, so clients retry over TCP, which
  only works with `--dnsTcp`. Answers to EDNS queries carry an OPT record.
* A DNS socket that cannot be bound is reported with its address, port and
  protocol, and a pointer to `--dnsBindAddress`.
* `--dnsBindAddress` defaults to `*`: every IPv4 and every IPv6 address (IPv6
  is skipped when the host has none). It used to be `*4`; pass `*4` to keep
  IPv4 only. The web API's default stays `*4`.
* Metrics: `udp_packets` becomes `dns_packets` and, like `dns_messages`, has a
  `transport` label (`udp`, `tcp`). New: `dns_truncated`,
  `dns_tcp_connections{outcome}` and `dns_tcp_open_connections`.
* An exception while answering a query no longer stops microdns (over UDP it
  ended the whole program) or closes the TCP connection: the query gets
  SERVFAIL, and the exception is traced and counted in
  `dns_handler_exceptions`. A UDP answer that cannot be sent is traced and does
  not stop microdns either.
* Metrics: `dns_ignores`, which stayed at zero, now counts ignored requests and
  has a `reason` label.
* `MicroDNS.DAI`, breaking: `Response` has a third constructor, `Decline`, for
  a request that is for another handler (REFUSED when nobody takes it);
  `Request` has a `requestVault` field, as in WAI, and is built with
  `newRequest`. New: `requestQuestions`, `errorResponse`.
* New `MicroDNS.Middleware`: combinators (`tryInOrder`, `routeZones`,
  `forZone`, `forTypes`, `onlyWhen`) and middlewares (`catchExceptions`,
  `traceRequests`, `countRequests`, `observe`, `rewriteResponse`). The README
  says how to write one.
* `MicroDNS.Handler`, breaking: `handleQuestion` no longer takes a `Runtime`
  and no longer counts, `countRequests` does; the server no longer traces
  requests, `traceRequests` does. The zone file and the dynamic registrations
  are now two `withRecords` middlewares around `answerFromRecords`, with the
  same answers as before.
* Registrations are authorized by tokens: `Authorization: Bearer <JWT>`, signed
  with EdDSA or ES256 and verified with the public keys of
  `--webTokenKeysFile`, for the audience `--webTokenAudience`. `exp`, `nbf` and
  `aud` are required, a `jti` makes a token single-use, and its grants say which
  apex, names, record types and actions it covers. `microdns keygen` makes the
  keys and `microdns token` the tokens.
* The `x-microdns-hmac` header is deprecated, and will be removed in a later
  release. It works as before with `--webHmacSecretFile`, which is now optional,
  and refuses to be an empty file. The README says how to move to tokens.
* `GET /registrations`, breaking: it was open to anyone, and is now off by
  default: it answers 404 (`listing-disabled`) whatever the credentials. Start
  microdns with the new `--debugListRegistrations` to keep using it.
  It then needs a token with the `list` action, which shows the records its
  grants cover, or the HMAC of the text `GET /registrations`.
* Metrics: new `dyn_auth{method,outcome}`. `dyn_registrations{status="success"}`
  counts all the registrations, not only those of `/register/auto`, and a
  request to that route without credentials is an `auth-error`, no longer an
  `error`.
* A registration replaces the records at its name whatever the case it is
  written in.
* Dynamic records are sets, one per name and type. With a token, a registration
  only replaces the records of its own type: a `TXT` no longer drops the `A` of
  the same name, nor an `AAAA` the `A`. With the deprecated HMAC it still
  replaces every type.
* `mode=append` on the `/register` routes adds a value next to the others, e.g.
  for two ACME challenges at one name.
* `lifetime=<seconds>` on the `/register` routes makes a record expire. The TTL
  of an answer goes down with what is left.
* New `DELETE /register/{a,aaaa,txt}/:subzone` and
  `DELETE /register/{a,aaaa,txt}/:subzone/:value`, for tokens with the `delete`
  action. The HMAC cannot delete.
* `--maxDynamicRecords` bounds the dynamic records, to 10000 by default, and a
  set holds 32 values at most: further registrations get a 503. There was no
  bound before.
* `GET /registrations` lists records by name and type; it was the latest first.
* Metrics: new `dyn_deletions{status}`, and
  `dyn_registrations{status="listing-disabled"}` for requests to
  `GET /registrations` while it is off.
* `MicroDNS.DynamicRegistration`, breaking: `initRuntime` takes a `Listing`,
  which turns `GET /registrations` on, and the `Limits` of the new
  `MicroDNS.RecordStore`.
* `--dnsRateLimit`, off by default, limits the UDP queries per second of each
  source prefix (/24 for IPv4, /56 for IPv6), and drops the others. They are
  counted in `dns_ignores{reason="rate-limited"}` and not logged.
  `--dnsRateLimitBurst`, `--dnsRateLimitIPv4Prefix`, `--dnsRateLimitIPv6Prefix`
  and `--dnsRateLimitMaxPrefixes` tune it. The README says what it does not
  protect from. As a middleware: `limitRate`, in the new `MicroDNS.RateLimit`.
* Metrics: `dns_questions` leaves out the questions of ignored requests, so that
  a flood of made-up names that is dropped does not take memory.
* A zone where other domains delegate their ACME DNS-01 challenges by `CNAME`, off
  by default: `--challengeApex`, with `--challengeSigningKeyFile` and
  `--challengeTokenDays`. `POST /challenges/tenants`, for tokens with the new
  `enrol` action, makes a tenant: a random name, and a token that only sets and
  deletes the challenge values of that name, and outlives a restart. Values
  expire in ten minutes by default and an hour at most, four at a name. The
  README has an example with certbot, in `examples/`.
* With `--challengeApex`, no other token nor the HMAC writes in that zone, and
  `dns_questions` counts its names as one. New metric: `dyn_enrolments{status}`.
* `MicroDNS.DynamicRegistration`, breaking: `initRuntime` takes an optional
  `ChallengeZone`, of the new `MicroDNS.Challenge`. `MicroDNS.Middleware` has
  `countRequestsNamed`.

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

## 0.2.0.0 -- 2026-09-30

* Depends on `prodapi-core` and `prodapi-web` instead of `prodapi`; the status
  page lists the versions of both.
* The upper bound on `base` is relaxed from `< 4.20` to `< 5`.
* The README shows an example usage, with a sample zone file in
  `fixtures/example.mzone`.

## 0.1.0.0 -- 2024-04-22

* First version. Released on an unsuspecting world.
