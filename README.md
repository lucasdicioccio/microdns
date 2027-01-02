# microdns

A minimalist DNS-authoritative server.

## FAQ

- what problem does this package solve?

My zeroth use-case is to have some dynamic-DNS of my own so that I can track
and automate some configs.

Then another use-case is to answer [ACME DNS-01 challenges](https://datatracker.ietf.org/doc/html/rfc8555#section-8.4) from
[Let's Encrypt](https://letsencrypt.org).

You could use microdns for many cases where you want to expose something on top
of DNS.

A nice thing is that microdns uses my
[prodapi](https://github.com/lucasdicioccio/prodapi) package and will give you
some metrics, and a somewhat uniform way of building services.

- will you support DNSSEC ?

unlikely but why not

- will you support PunyCode ?

if some user asks politely


## Usage

To date, `microDNS` serves fixed records from a file and everything else from
memory. That is, you need to configure `microDNS` after it's started and will
lose everything if it restarts. You add DNS records by calling an HTTP(s)-API.

The HTTP(s)-API calls are authorized by signed tokens (JWT), each saying which
names and record types its bearer may set (see
[Authentication](#authentication)). The shared-secret HMAC-256 of earlier
versions still works when configured, but is deprecated: it is not very strong,
so do not expose the HTTP-configuration API on the Internet with it.

## Design

The implementation of `microDNS` ressembles roughly the modern HTTP server: a
server API (`MicroDNS.DAI`) much like
[WAI](https://hackage.haskell.org/package/wai) separates servers from handlers.
A reference implementation (`MicroDNS.Server`) serves DNS over UDP (one
datagram at a time) and optionally over TCP (a thread per connection), with the
same handler. There are helpers (`MicroDNS.Handler`) to implement
applications based on lookup-functions so that you merely have to provide an
`IO [DNS.ResourceRecord]`, and combinators and middlewares
(`MicroDNS.Middleware`) to put handlers together.  Finally, a `MicoDNS.MicroZone` defines a zone-like
parser and `MicroDNS.DynamicRegistration` provides an HTTP(s)
configuration-interface.

### Writing a middleware

As in WAI, a handler gives its response to a continuation, and a middleware
wraps a handler:

```haskell
type Handler = Request -> (Response -> IO ()) -> IO ()
type Middleware = Handler -> Handler
```

A response is one of:

- `RespondMessage message`: send this message;
- `Ignore reason`: send nothing. The reason labels the `dns_ignores` counter,
  so use a fixed text, never something taken from the request;
- `Decline`: not mine, ask the next handler. The server answers REFUSED when
  nobody takes the request.

So a middleware can answer by itself, change the request, or look at the
response on its way out. This one drops `ANY` queries, and this handler
answers the TXT queries of one sub-zone, before the usual records:

```haskell
{-# LANGUAGE OverloadedStrings #-}

import MicroDNS
import qualified Network.DNS as DNS

dropAny :: Middleware
dropAny handler req respond
    | any ((== DNS.ANY) . DNS.qtype) (requestQuestions req) = respond (Ignore "any-query")
    | otherwise = handler req respond

app :: Runtime -> IO [DNS.ResourceRecord] -> IO [DNS.ResourceRecord] -> Handler
app rt challenges records =
    traceRequests (tracer rt)
        . countRequests (counters rt)
        . catchExceptions (reportException rt)
        . dropAny
        $ tryInOrder
            [ forZone acme . forTypes [DNS.TXT] . withRecords challenges $ answerFromRecords [acme]
            , withRecords records $ answerFromRecords [apexify "example.com."]
            ]
  where
    acme = apexify "acme.example.com."
```

`MicroDNS.Middleware` has the parts:

- `tryInOrder` asks handlers in turn until one does not decline;
- `routeZones` picks the handler of the closest zone; `forZone`, `forTypes` and
  `onlyWhen` make a handler decline everything else;
- `catchExceptions` answers SERVFAIL when a handler throws; `traceRequests` and
  `countRequests` do the logs and the metrics; `observe` and `rewriteResponse`
  are hooks for your own.

`MicroDNS.RateLimit` has `limitRate`, which ignores the queries over a limit per
source prefix (see
[Limiting the rate of queries](#limiting-the-rate-of-queries)).

Good to know:

- Middlewares composed with `.` run from the first to the last on a request,
  and from the last to the first on its response. Keep `countRequests` outside
  what ignores or fails, so that it sees those too.
- Respond once, before returning. Requests over UDP are handled one at a time,
  so a slow handler delays the others.
- The server outlives a handler that throws, with or without
  `catchExceptions`. If you catch exceptions yourself, let the asynchronous
  ones through (`trySync` does): timeouts and shutdown need them.
- To hand something to the handlers inside, put it in the request's
  `requestVault`, a [vault](https://hackage.haskell.org/package/vault) as in
  WAI. State that outlives a request belongs in an `IORef` or the like, made
  before the middleware.
- Two sources of records for the same zone are two `withRecords` around one
  `answerFromRecords`, as the zone file and the dynamic registrations are. Two
  handlers in `tryInOrder` would not follow a CNAME from one source to the
  other, and the first would answer NXDOMAIN for the names of the second.

## How to run?

Unless you have really good reasons not to do so, run microdns on port 53.
It answers over UDP on that port, on every IPv4 and IPv6 address by default
(`--dnsBindAddress` narrows it).

DNS over TCP is off by default: pass `--dnsTcp` to also listen on TCP on the
same port and addresses. TCP connections then close after
`--dnsTcpIdleTimeout` seconds without a message (10 by default), and at most
`--dnsTcpMaxConnections` (64 by default) are open at once; microdns refuses to
start when given one of these two without `--dnsTcp`.

A UDP answer too large for the query (512 bytes, or the EDNS size up to 1232)
is sent truncated, with the TC bit set and no records, and the client is
expected to retry over TCP. Without `--dnsTcp` that retry fails, so turn it on
if you serve large answers (many or long TXT records). Some resolvers also
send queries over TCP without trying UDP first.

If another DNS server on the host already listens on TCP port 53 of any
address, even only `127.0.0.1`, `--dnsTcp` on every address fails with
"Address already in use": pass `--dnsBindAddress` with the public address.

You also need to listen on a TCP port of your choice for configuration
requests. We strongly recommend to use TLS to protect API-calls: whoever sees a
token can use it until it expires.

Assuming you're running some Linux.

IMHO, the best is to run chrooted with only enough privileges to do networking
and read the certificate and public-key files.

Say you've installed `microdns` in `/usr/local/bin`, you can grant the binary
the right to listen on port 53 even for non-root users using Linux capabilities
(`man 7 capabilities`).

```console
setcap 'cap_net_bind_service=+ep' /usr/local/bin/microdns
```

### Limiting the rate of queries

DNS over UDP is prone to abuse: a source address is easily spoofed, so a server
can be made to send its answers to a victim. `--dnsRateLimit 20` answers at
most 20 UDP queries per second for each source prefix, and drops the others
without an answer. It is off by default. These settings go with it, and microdns
refuses to start when given one of them without it, or a value out of range:

- `--dnsRateLimitBurst`: queries a prefix may send at once after a quiet time
  (5 times the rate by default);
- `--dnsRateLimitIPv4Prefix` and `--dnsRateLimitIPv6Prefix`: the length of a
  prefix (24 and 56 by default). An IPv4-mapped IPv6 address counts as its IPv4
  address;
- `--dnsRateLimitMaxPrefixes`: prefixes remembered at once (10000 by default, at
  about 160 bytes each, and a few times that while memory is collected).

Dropped queries are counted in `dns_ignores{reason="rate-limited"}`, and in
`dns_packets` and `dns_messages`. They are not in the logs, nor in
`dns_questions`, so that a flood does not fill the disk or the memory with them.

What to expect from it:

- When it remembers as many prefixes as it may, a new one takes the place of the
  one seen least recently, which starts afresh if it comes back. So a flood from
  many spoofed prefixes does not use more memory and does not lock new clients
  out, but its queries are answered: the limit is per prefix, not for the whole
  server.
- Someone who spoofs the addresses of a prefix uses up its allowance. If they
  pick a large resolver, the real queries of that resolver compete with the
  spoofed ones, and some are dropped. Resolvers retry, but choose a rate well
  above what your busiest resolver sends.
- Queries over TCP (`--dnsTcp`) are not limited and take nothing from the
  allowance: their source address cannot be spoofed as easily, and
  `--dnsTcpMaxConnections` and `--dnsTcpIdleTimeout` bound the connections.

A limit in the firewall does something else: it protects the whole machine, and
drops packets before microdns spends time on them. An example, using netfilter:

```console
nft add rule inet filter input udp dport 53 limit rate over 10/second drop
```

This rule counts every source together, so any flood above its rate also shuts
out the legitimate clients. With `--dnsRateLimit` to keep each prefix in check,
set it much higher, to what the machine and its network can take: it then
bounds the floods that come from many prefixes.

## Dynamic registration

There are only a few available API-based registration:

Expose the client IP as A (or AAAA for IPv6 clients) `${subzone}.${apex}`
(mostly for the dynamic-DNS problem).

Automatic registration using the client IP (using the `x-forwarded-for` header if present):
- `POST /register/auto/:subzone?apex=:apex`

Exposing A or AAAA records (syntax follows [using Net.IPv{4,6} decode](https://hackage.haskell.org/package/ip-1.7.7/docs/Net-IPv4.html#v:decode)).
- `POST /register/a/:subzone/:value?apex=:apex`
- `POST /register/aaaa/:subzone/:value?apex=:apex`

A subzone may start with the wildcard label `*` (URL-encoded as `%2A`, e.g.,
`POST /register/a/%2A.tun/192.0.2.9?apex=example.com.`): the record then
answers any name below `tun.example.com.` that has no records of its own. A `*`
anywhere else in the subzone is refused with a 400.

Expose `TXT ${subzone}.${apex} ${value}` (mostly for ACME-challenge token).
- `POST /register/txt/:subzone/:value?apex=:apex`

List the registered records.
- `GET /registrations`

This one is a help for debugging, off by default: unless microdns runs with
`--debugListRegistrations`, it answers 404 (`listing-disabled`) to everyone,
with or without valid credentials. With the flag it still wants a token with
the `list` action (see below). Requests made while it is off are traced as
`ListingDisabled` and counted in `dyn_registrations{status="listing-disabled"}`.

### Record sets

Dynamic records are kept in sets, one per name and type. By default a
registration replaces the set of its own name and type, and leaves the other
types at that name alone: registering a `TXT` keeps the `A`, and registering an
`AAAA` keeps the `A` too. Two optional parameters go with every `/register`
route:

- `mode=append` adds the value to its set instead (`mode=replace` is the
  default). Adding a value that is already there keeps one, with the new
  lifetime;
- `lifetime=:seconds`, from 1 to 999999999: the record is gone after that.
  Without it, the record stays until it is replaced, deleted, or microdns
  restarts.

An ACME order for `example.com` and `*.example.com` needs two values at once:

```console
curl -X POST -H "Authorization: Bearer $token" "https://ns1.example.com:3333/register/txt/_acme-challenge/$first?lifetime=600"
curl -X POST -H "Authorization: Bearer $token" "https://ns1.example.com:3333/register/txt/_acme-challenge/$second?mode=append&lifetime=600"
```

The TTL of an answer is 300 seconds, or what is left of the lifetime of the
first record of the set to expire, so that caches do not keep it for longer.

Delete one value, or the whole set of a name and type (`a`, `aaaa` or `txt`):
- `DELETE /register/txt/:subzone/:value?apex=:apex`
- `DELETE /register/txt/:subzone?apex=:apex`

The answer says how many records were deleted, e.g. `{"deleted":1}`; zero is not
an error. An empty value deletes the whole set, so check that a script's
variable is set. Deleting needs a token whose grant has the `delete` action.
There is no way to delete with the HMAC, nor to delete a record of the zone
file.

microdns keeps at most `--maxDynamicRecords` records (10000 by default), and 32
in one set. Above that a registration gets a 503 (`too-many-records` or
`too-many-values`) and changes nothing. The `dyn_records` metric is the number
of records, counted every five seconds when the expired ones are removed from
memory, and `dyn_deletions` counts the requests to delete by `status`.

### Authentication

Every route wants a token in the request, `GET /registrations` included when
`--debugListRegistrations` turns it on:

```
Authorization: Bearer ${token}
```

A token is a [JWT](https://datatracker.ietf.org/doc/html/rfc7519) signed with a
private key that microdns never sees: the server only has the public keys, so
nothing on it can make a token. Make a key pair, start microdns with the public
keys and an audience (a name for this server, so that a token for another one is
no use here), and mint tokens where the private key is:

```console
microdns keygen --privateKeyFile private.jwk --publicKeysFile public.jwks
microdns plain --webTokenKeysFile public.jwks --webTokenAudience ns1.example.com ...
microdns token --privateKeyFile private.jwk --audience ns1.example.com \
  --validForSeconds 86400 \
  --grant '{"apex":"example.com.","name":{"exact":"home"},"types":["A","AAAA"],"actions":["set"]}'
```

`--grant` can be repeated, and `--singleUse` makes a token that is accepted
once. Then:

```console
curl -X POST -H "Authorization: Bearer $token" https://ns1.example.com:3333/register/a/home/192.0.2.7
```

A grant has these four fields and no other:

- `apex`: the apex of the request (the `apex` parameter, or `--dnsApex`);
- `name`: relative to the apex, `{"exact":"home"}` for that name only, or
  `{"suffix":"dyn"}` for `dyn` and every name below it. `{"suffix":"@"}` is
  every name of the apex. An exact name may start with `*`, a suffix covers the
  wildcards below it;
- `types`: some of `A`, `AAAA` and `TXT`;
- `actions`: some of `set` (`POST` on the `/register` routes), `delete`
  (`DELETE` on them), `list` (`GET /registrations`, which only shows the
  records covered, and needs `--debugListRegistrations`) and `enrol`
  (`POST /challenges/tenants`, which needs `--challengeApex`, see below).

One grant has to cover the whole request, and the request only changes records
of its own name and type, even when the grant covers more. With a token, a name is made of letters, digits, `-` and `_`.

Any other tool can mint tokens: sign with EdDSA (Ed25519) or ES256 (P-256),
nothing else is accepted, and set these claims:

- `aud`, `exp` and `nbf`, all required;
- `microdns_grants`: the list of grants;
- `jti`, optional: the token is then accepted once. microdns remembers it in
  memory until it expires, so a restart forgets it: keep such tokens short-lived.

`--webTokenKeysFile` takes a JWK set, or one JWK. To change keys, have the old
and the new one in the set for a while. microdns reads the file when it starts,
and restarting it loses the registrations. A token cannot be revoked other than
by removing its key.

A refused request gets a 401 (invalid token) or a 403 (no credentials, or not
covered by a grant) with one word saying why. The `dyn_auth` metric counts
requests by `method` and `outcome` (`authorized`, `expired`, `bad-signature`,
`not-covered`, `replayed`...). Tokens can be replayed by whoever sees them: use
TLS.

#### Moving from the HMAC

The shared-secret HMAC is deprecated and will be removed in a later release. It
opens every name of every apex to anyone who has the secret, never expires, and
covers neither the value nor the record type. It is only accepted when
microdns is given `--webHmacSecretFile`:

`x-microdns-hmac: ${base16-encode(hmac(${secret_key},${apex}${subzone}))}`

The apex is the empty string when missing from the URL query params. That is,
apex is not replaced with the one given on the command-line. For
`GET /registrations`, which needs `--debugListRegistrations`, the HMAC is that of
the text `GET /registrations`.

Without `mode=append`, a registration with the HMAC replaces the records of
every type at its name, as it always did. With a token it only replaces those
of its own type: a client that relied on the former, such as a host going from
IPv4 to IPv6 with `/register/auto`, has to delete the other type.

To move:

1. add `--webTokenKeysFile` and `--webTokenAudience` next to
   `--webHmacSecretFile`: both kinds of clients are served;
2. give each client a token with grants for its own names, in place of the
   secret. A request with a bearer token is judged on the token alone, even
   when it also has an HMAC. A client that lists the registrations needs a grant
   with the `list` action, and microdns `--debugListRegistrations`;
3. when `dyn_auth{method="hmac"}` no longer moves, remove `--webHmacSecretFile`.
   Without `--debugListRegistrations`, requests to list are not counted there.

### Answering ACME challenges for other domains

microdns can be the place where domains hosted elsewhere delegate their ACME
DNS-01 challenges, so that whoever renews a certificate needs no credentials for
the real DNS provider (the model of
[acme-dns](https://github.com/joohoi/acme-dns)). Each tenant gets a random name
in a zone for that, and a token that can do one thing: set and delete the
challenge values (`TXT`) of that name. microdns does not talk to Let's Encrypt
itself and issues no certificate.

It is off by default. To run it, make a second key pair and name a zone:

```console
microdns keygen --privateKeyFile challenge.jwk --publicKeysFile challenge.jwks
microdns tls --dnsApex example.com. \
  --webTokenKeysFile public.jwks --webTokenAudience ns1.example.com \
  --challengeApex challenges.example.com. --challengeSigningKeyFile challenge.jwk ...
```

- `--challengeSigningKeyFile` is the private key that signs the tokens of the
  tenants, and the only private key that microdns reads. It is trusted for the
  names of the challenge zone and nothing else; microdns refuses to start when it
  is one of `--webTokenKeysFile`. Keep it: with the same key, names and tokens
  work after a restart. With another one every tenant has to enrol again.
- `--challengeTokenDays` is how long the token of a new tenant is valid (3650
  days by default).

When `--challengeApex` is below a zone that microdns already serves, no DNS
record is needed. Otherwise delegate it to microdns as any zone, and give it
its `NS` in the zone file, under `microdns:apex challenges.example.com.`.

#### Enrolling a tenant

Enrolling wants a token with the `enrol` action on the challenge zone. Keep one
for yourself, or hand out one that works once (`--singleUse`):

```console
microdns token --privateKeyFile private.jwk --audience ns1.example.com --singleUse \
  --grant '{"apex":"challenges.example.com.","name":{"suffix":"@"},"types":["TXT"],"actions":["enrol"]}'
curl -X POST -H "Authorization: Bearer $enroller" https://ns1.example.com:3333/challenges/tenants
```

The answer has the `name` to delegate to, its `leaf` and `apex`, the `token`, and
when the token `expires` (in seconds since 1970). The name is drawn by microdns:
nobody can ask for a given one. The answer is shown once, microdns keeps nothing.

The owner of the domain then adds this record at their usual DNS provider, once
and for all. It also serves for `*.example.org`:

```
_acme-challenge.example.org. CNAME 5f0c...e1.challenges.example.com.
```

Use one tenant per domain.

#### Getting a certificate

The token works on the usual routes, for its name only:

- `POST /register/txt/:leaf/:value?apex=challenges.example.com.&mode=append`
- `DELETE /register/txt/:leaf/:value?apex=challenges.example.com.`

Use `mode=append`: a certificate for a domain and its wildcard needs two values at
the same name, and without it the second replaces the first. In this zone:

- a value has to be an ACME one, 43 characters of base64url (`bad-challenge`
  otherwise);
- a value is gone after ten minutes, or after the `lifetime` asked, of an hour at
  most (`bad-lifetime` above that);
- a name has four values at most (`too-many-values`), and the zone 10000. They
  do not count in `--maxDynamicRecords`, and `GET /registrations` does not show
  them;
- answers, and the absence of one, are cached for ten seconds at most.

For [certbot](https://certbot.eff.org),
[`examples/certbot-hook.sh`](https://github.com/lucasdicioccio/microdns/blob/main/examples/certbot-hook.sh)
does both calls. Put the answer of the enrolment in
`/etc/microdns-tenants/example.org`, readable by root only:

```
url=https://ns1.example.com:3333
leaf=5f0c...e1
apex=challenges.example.com.
token=...
```

then:

```console
certbot certonly --manual --preferred-challenges dns \
  --manual-auth-hook '/usr/local/bin/certbot-hook.sh add' \
  --manual-cleanup-hook '/usr/local/bin/certbot-hook.sh remove' \
  -d example.org -d '*.example.org'
```

certbot remembers the hooks for the renewals. Clients made for acme-dns do not
work: there is no `/update` endpoint.

#### Who can do what

- No other token writes in the challenge zone, not even one for every name of the
  zone around it, nor does the HMAC.
- Whoever has the token of a tenant can get certificates for the domains that
  delegate to its name. One token cannot be revoked: enrol again and change the
  `CNAME`, which makes the old name useless, or change the signing key, which
  ends every token.
- Whoever runs microdns, or has the signing key, can get certificates for every
  domain that delegates to it. A domain can narrow this to its own ACME account
  with a `CAA` record that has an `accounturi`
  ([RFC 8657](https://datatracker.ietf.org/doc/html/rfc8657)).
- `dyn_enrolments` counts the requests to enrol by `status`. `dns_questions`
  counts all the names of the zone as one, `*.challenges.example.com.`.

## MicroZone Files

MicroDNS uses its own zone file with limited support for DNS records (e.g., all TTL are 300, no support for CHAOS class).

An example file with comments is as follows:

```
-- comments start with "--"
-- all records have fixed TTL to 300
-- a leftmost "*" label is a wildcard (RFC 4592): it answers names below it that have no records of their own
-- the @ special syntax replaces the current apex in some records (from the commandline or overriden)
-- otherwise, all domain names are fqdns

-- A and AAAA records
A example.com. 1.2.3.4
AAAA example.com. ::1.2.3.4

-- TXT wants quoted strings
TXT example.com. "microdns has \"quoted\" strings with \\ (backslashes)"
TXT @ "apex syntax"

-- CAA has two quoted strings
CAA example.com. "issue" "letsencrypt"

-- MX

MX example.com. 10 1.2.3.4
MX example.com. 100 spool.example.com.

-- CNAME

CNAME dir.example.com. directory.example.com

-- wildcards: any name below wild.example.com. without its own records gets this A
A *.wild.example.com. 5.6.7.8
-- a name with records of its own (of any type) is not answered by the wildcard
TXT exact.wild.example.com. "no A here"

-- SRV have only priority
SRV _altweb._tcp.example.com. 10 8080 1.2.3.4

-- NS and SOA for an apex: each apex (--dnsApex, and every microdns:apex below)
-- gets an NS naming the apex itself and an SOA when the file gives none
NS @ ns1.example.com.
-- SOA takes the primary nameserver and the contact mailbox (serial 1, negative TTL 300)
SOA @ ns1.example.com. hostmaster.example.com.

microdns:apex other.example.com.

TXT @ "apex syntax in other.example.com."

```

The zones microdns answers for are the apex given with `--dnsApex` and every
apex named by a `microdns:apex` directive. Inside them, microdns answers like
an authoritative server: a name with no records at all (and no wildcard
covering it) gets NXDOMAIN, a name that has records of other types only gets
NOERROR with no answer, and both carry the zone's SOA in the authority
section. Names outside every zone get NOERROR with no answer.

# Example

```
cabal update
cabal run -- microdns keygen --privateKeyFile private.jwk --publicKeysFile public.jwks
cabal run -- microdns plain --dnsPort 5454 --dnsApex example.com. --webTokenKeysFile public.jwks --webTokenAudience localhost --webPort 3333  --zoneFile fixtures/example.mzone
```

then `dig +short @127.0.0.1 -p5354 example.com 1.2.3.4` .

By default the web API binds every IPv4 address (`*4`) and DNS every IPv4 and
IPv6 address (`*`). `--webBindAddress` and `--dnsBindAddress` pick another
address for the web API and the DNS sockets: a literal (`127.0.0.1`, `::1`, a
host's public address) or a wildcard (`*4` every IPv4 address, `*6` every IPv6
address, `*` both). For instance
`--webBindAddress 127.0.0.1` keeps the API off the network, and binding DNS
on the public address avoids colliding with `systemd-resolved`'s stub on
`127.0.0.53:53`.

## Tests

`cabal test` runs everything but an ACME order from end to end, which needs
[Pebble](https://github.com/letsencrypt/pebble), certbot, `curl` and `openssl`. It
says so when it skips it. To run it too, on `127.0.0.1` only:

```console
MICRODNS_TEST_PEBBLE=/path/to/pebble MICRODNS_TEST_CERTBOT=/path/to/certbot cabal test
```

## Website

The site in [`website/`](website) is a [Kitchen-Sink](https://kitchensink-tech.github.io/)
project, the same shape as agents-exe's: `website/src/` is the source and
`docs/` is what GitHub Pages serves. To preview and publish it:

```sh
kitchen-sink serve --srcDir website/src --outDir website/www --servMode DEV --httpPort 7655
./website/scripts/publish.sh            # produce into docs/ for publishing; commit the result
```

## TODO list

- dns-zones
  - eager, port and others parsing
  - some validation of zone values
- dynamic registration
  - support more record types
  - remove the deprecated HMAC
- server/handler
  - switch DNS lib to `dnsext`
- runtime/app
  - optionally expose a "self SRV record"
