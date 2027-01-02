{-# LANGUAGE DataKinds #-}
{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}

{- | A zone where other people's domains delegate their ACME DNS-01 challenges:
@_acme-challenge.example.org CNAME \<tenant\>.\<apex of this zone\>@.

A tenant is a random name and a token to set and delete the TXT values of that
name, and nothing else. Nothing is kept about tenants: the token says it all, so
they outlive a restart, but one cannot be revoked alone.

The key that signs the tokens of tenants is on the server. It is trusted for
the names of this zone only, and refused when the rest of the registration API
trusts it too.
-}
module MicroDNS.Challenge (
    -- * the zone
    ChallengeZone,
    newChallengeZone,
    zoneApex,
    zoneAuthenticator,
    zoneStore,

    -- * tenants
    Tenant (..),
    newTenantLeaf,
    issueTenant,

    -- * what a tenant may store
    challengeLimits,
    challengeLifetime,
    validChallenge,

    -- * answering
    challengeTTL,
    challengeHandler,
    zoneRecords,
) where

import qualified Crypto.JOSE.JWK as JOSE
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.ByteString.Char8 as Char8
import Data.Char (isAsciiLower, isAsciiUpper, isDigit)
import Data.IORef (IORef, newIORef, readIORef)
import Data.List (sortOn)
import Data.Ord (Down (..))
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import Data.Time.Clock (NominalDiffTime)
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import qualified Network.DNS as DNS
import System.Entropy (getEntropy)

import MicroDNS.Authorization
import MicroDNS.DAI
import MicroDNS.Handler
import MicroDNS.Middleware (forZone)
import MicroDNS.RecordStore (Limits (..), Seconds, Store)
import qualified MicroDNS.RecordStore as Store
import MicroDNS.Token

-- | No 'Show': it has a private key.
data ChallengeZone = ChallengeZone
    { zoneApex :: Apex
    , zoneAuthenticator :: Authenticator
    -- ^ accepts the tokens of tenants only
    , zoneStore :: IORef Store
    -- ^ apart from the other dynamic records, which tenants cannot crowd out
    , zoneSigningKey :: JOSE.JWK
    , zoneAudience :: Audience
    , zoneTokenValidity :: NominalDiffTime
    }

{- | A zone at an apex, which signs tokens with a private key, for the audience
of the web API and for some time. The verifier is that of the web API.
-}
newChallengeZone :: Verifier -> JOSE.JWK -> NominalDiffTime -> Text -> IO (Either String ChallengeZone)
newChallengeZone webVerifier key validity apex =
    case checked of
        Left err -> pure $ Left err
        Right (labels, keys) -> do
            auth <- newAuthenticator (Just $ Verifier keys audience) Nothing
            store <- newIORef Store.emptyStore
            pure $ Right $ ChallengeZone (apexFromText $ renderLabels labels) auth store key audience validity
  where
    audience = verifierAudience webVerifier

    checked = do
        labels <- maybe (Left "not a valid apex") Right $ parseLabels apex
        -- room for the label of a tenant
        if Text.length (renderLabels labels) > 253 - 33 then Left "the apex is too long" else Right ()
        keys <- maybe (Left "the signing key has no public key") Right $ verificationKeysOf key
        if verifierKeys webVerifier `trusts` key
            then Left "the signing key is one of the web API's keys: make another one, which opens nothing else"
            else Right (labels, keys)

-- | What a new tenant gets. No 'Show': it has the token.
data Tenant = Tenant
    { tenantName :: Text
    -- ^ the target of the CNAME
    , tenantLeaf :: Text
    , tenantToken :: Text
    , tenantTokenExpiry :: POSIXTime
    }

{- | 128 random bits, so that a name is neither guessed nor drawn twice. Clients
have no say in it: a name that somebody delegated to cannot be asked for.
-}
newTenantLeaf :: IO Text
newTenantLeaf = Text.decodeUtf8 . Base16.encode <$> getEntropy 16

-- | Signs the token of a tenant, for the name that the enrolment is allowed.
issueTenant :: ChallengeZone -> ActionAuthorized 'Enrol -> IO (Either String Tenant)
issueTenant zone auth = do
    now <- getPOSIXTime
    let expiry = now + zoneTokenValidity zone
        (leaf, grant) = enrolledGrant auth
    -- valid since a little before, in case the clock is set back
    signed <- mintToken (zoneSigningKey zone) $ Claims [zoneAudience zone] (now - 30) expiry Nothing [grant]
    pure $ (\token -> Tenant (leaf <> "." <> Text.decodeUtf8 (getApex $ zoneApex zone)) leaf (Text.decodeUtf8 token) expiry) <$> signed

{- | Four values at a name: an order for a domain and its wildcard needs two, and
an order that was interrupted may have left two behind.
-}
challengeLimits :: Limits
challengeLimits = Limits{maxRecords = 10_000, maxSetRecords = 4}

-- | Ten minutes unless asked otherwise, and an hour at most.
challengeLifetime :: Maybe Seconds -> Maybe Seconds
challengeLifetime Nothing = Just 600
challengeLifetime (Just seconds)
    | seconds <= 3600 = Just seconds
    | otherwise = Nothing

{- | Whether it is what DNS-01 wants in a TXT record: a SHA-256 digest in
base64url (RFC 8555, section 8.4). The zone is no place to publish other texts.
-}
validChallenge :: DNS.RData -> Bool
validChallenge (DNS.RD_TXT txt) = ByteString.length txt == 43 && Char8.all base64url txt
  where
    base64url c = isAsciiLower c || isAsciiUpper c || isDigit c || c == '-' || c == '_'
validChallenge _ = False

{- | Seconds that resolvers may keep an answer of the zone, and the absence of
one: a validator that asked too early, or for the last order, asks again soon.
-}
challengeTTL :: DNS.TTL
challengeTTL = 10

{- | Answers the names of the zone as its authoritative server, and declines the
others. Takes the 'zoneRecords'.
-}
challengeHandler :: ChallengeZone -> [DNS.ResourceRecord] -> Handler
challengeHandler zone fixed =
    forZone (zoneApex zone)
        . withRecords (pure fixed)
        . withRecords challenges
        $ answerFromRecords [zoneApex zone]
  where
    challenges = map shortLived <$> (Store.records <$> Store.now <*> readIORef (zoneStore zone))
    shortLived rr = rr{DNS.rrttl = min challengeTTL $ DNS.rrttl rr}

{- | The records of the zone file that are in the zone, with an SOA and NS
records at its apex. Takes the apexes and the records of the zone file.

Without NS records of its own, the zone has those of the closest zone around
it, as the same server answers for both. The SOA has a short negative TTL.
-}
zoneRecords :: Apex -> [Apex] -> [DNS.ResourceRecord] -> [DNS.ResourceRecord]
zoneRecords apex apexes records =
    map shortNegatives $ withApexRecords [apex] $ own <> inherited
  where
    name = apexName apex
    own = filter (inZone name . normalizeName . DNS.rrname) records

    inherited
        | any (ownsType DNS.NS name) own = []
        | otherwise = case sortOn (Down . Text.length) [n | n <- map apexName apexes, n /= name, inZone n name] of
            [] -> []
            (parent : _) -> [rr{DNS.rrname = getApex apex} | rr <- withApexRecords apexes records, ownsType DNS.NS parent rr]

    shortNegatives rr = case DNS.rdata rr of
        DNS.RD_SOA primary contact serial refresh retry expire _
            | ownsType DNS.SOA name rr -> rr{DNS.rrttl = challengeTTL, DNS.rdata = DNS.RD_SOA primary contact serial refresh retry expire challengeTTL}
        _ -> rr
