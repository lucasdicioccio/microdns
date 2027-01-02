{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedStrings #-}

{- | Tokens, grants and the legacy HMAC, without the server. Every key is made
for the run.
-}
module AuthorizationSpec (authorizationChecks, signedWith) where

import qualified Crypto.Hash.SHA256 as SHA256
import qualified Crypto.JOSE.Compact as JOSE
import qualified Crypto.JOSE.JWK as JOSE
import qualified Crypto.JOSE.JWS as JOSE
import Data.Aeson (Value (..), object, toJSON, (.=))
import qualified Data.Aeson as Aeson
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KeyMap
import Data.ByteString (ByteString)
import qualified Data.ByteString as ByteString
import qualified Data.ByteString.Base16 as Base16
import qualified Data.ByteString.Char8 as Char8
import qualified Data.ByteString.Lazy as LByteString
import Data.Either (isLeft, isRight)
import Data.Functor.Identity (Identity (..))
import Data.Maybe (isNothing)
import Data.Text (Text)
import qualified Data.Text as Text
import qualified Data.Text.Encoding as Text
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import qualified Network.DNS as DNS

import MicroDNS.Authorization
import MicroDNS.Handler (apexFromText)
import qualified MicroDNS.RecordStore as Store
import MicroDNS.Token

authorizationChecks :: [(String, IO Bool)]
authorizationChecks =
    concat [nameChecks, grantChecks, keyChecks, tokenChecks, requestChecks, recordChecks, replayChecks, hmacChecks]

pureCheck :: String -> Bool -> (String, IO Bool)
pureCheck name ok = (name, pure ok)

nameChecks :: [(String, IO Bool)]
nameChecks =
    [ pureCheck "names: case and a trailing dot do not matter" $ parseLabels "WWW.Example.COM." == Just ["www", "example", "com"]
    , pureCheck "names: what is not plain labels is refused" $
        all
            (isNothing . parseLabels)
            ["", ".", "a..b", ".a", "a..", "a b", "a\\.b", "\\100yn", "a/b", "*", "*.a", "@", "\8490", "\233", Text.replicate 64 "a", Text.intercalate "." (replicate 128 "a")]
    , pureCheck "leaves: a wildcard only as the whole leftmost label" $
        parseLeaf "*.tun" == Just ["*", "tun"] && parseLeaf "*" == Just ["*"] && all (isNothing . parseLeaf) ["a.*", "a*", "*a", "*.*", "*.", "a."]
    ]

grantJson :: [(Text, Value)] -> Value
grantJson changes = object [Key.fromText k .= v | (k, v) <- changes <> filter ((`notElem` map fst changes) . fst) base]
  where
    base =
        [ ("apex", "example.com.")
        , ("name", object ["exact" .= ("home" :: Text)])
        , ("types", toJSON ["A" :: Text])
        , ("actions", toJSON ["set" :: Text])
        ]

grantOf :: [(Text, Value)] -> Grant
grantOf changes = case Aeson.fromJSON $ grantJson changes of
    Aeson.Success g -> g
    Aeson.Error err -> error err

exact, suffix :: Text -> (Text, Value)
exact n = ("name", object ["exact" .= n])
suffix n = ("name", object ["suffix" .= n])

texts :: Text -> [Text] -> (Text, Value)
texts k vs = (k, toJSON vs)

grantChecks :: [(String, IO Bool)]
grantChecks =
    [ pureCheck "an exact grant covers its name" $ coversA (grantOf []) "home"
    , pureCheck "an exact grant covers nothing below, above or beside" $ not $ any (coversA $ grantOf []) ["a.home", "*.home", "home2", "xhome", "*"]
    , pureCheck "a suffix grant covers its name and those below" $ all (coversA $ grantOf [suffix "Dyn"]) ["dyn", "a.dyn", "a.b.DYN", "*.dyn"]
    , pureCheck "a suffix goes by labels" $ not $ any (coversA $ grantOf [suffix "dyn"]) ["evil-dyn", "evildyn", "a.evil-dyn", "dyn.a", "*"]
    , pureCheck "a suffix @ covers every name of the apex" $ all (coversA $ grantOf [suffix "@"]) ["a", "a.b", "*"]
    , pureCheck "a grant covers its apex only" $
        let g = grantOf [suffix "@"]
         in covers g Set A ["example", "com"] ["a"] && not (any (\apex -> covers g Set A apex ["a"]) [["evil-example", "com"], ["sub", "example", "com"], ["com"], []])
    , pureCheck "a grant covers its types only" $ not $ any (\t -> covers (grantOf []) Set t ["example", "com"] ["home"]) [AAAA, TXT]
    , pureCheck "a grant covers its actions only" $ not $ any (\a -> covers (grantOf []) a A ["example", "com"] ["home"]) [Delete, List]
    , pureCheck "a grant reads back as written" $
        all (\g -> Aeson.fromJSON (toJSON g) == Aeson.Success g) [grantOf [], grantOf [suffix "@"], grantOf [exact "*.a", texts "types" ["TXT", "A"], texts "actions" ["list", "delete"]]]
    ]
        <> [ pureCheck ("refused grant: " <> name) $ case Aeson.fromJSON value :: Aeson.Result Grant of
                Aeson.Error _ -> True
                Aeson.Success _ -> False
           | (name, value) <- badGrants
           ]
  where
    coversA g leaf = maybe False (covers g Set A ["example", "com"]) $ parseLeaf leaf

badGrants :: [(String, Value)]
badGrants =
    [("without " <> Text.unpack k, without k $ grantJson []) | k <- ["apex", "name", "types", "actions"]]
        <> [ ("unknown field", grantJson [("value", "192.0.2.1")])
           , ("unknown name field", grantJson [("name", object ["exact" .= ("a" :: Text), "except" .= ("b" :: Text)])])
           , ("exact and suffix", grantJson [("name", object ["exact" .= ("a" :: Text), "suffix" .= ("a" :: Text)])])
           , ("empty name", grantJson [("name", object [])])
           , ("name as text", grantJson [("name", "a")])
           , ("empty suffix", grantJson [suffix ""])
           , ("wildcard suffix", grantJson [suffix "*.a"])
           , ("root apex", grantJson [("apex", ".")])
           , ("unknown type", grantJson [texts "types" ["A", "MX"]])
           , ("type *", grantJson [texts "types" ["*"]])
           , ("no type", grantJson [texts "types" []])
           , ("unknown action", grantJson [texts "actions" ["set", "rename"]])
           , ("no action", grantJson [texts "actions" []])
           , ("null types", grantJson [("types", Null)])
           ]

without :: Text -> Value -> Value
without k (Object o) = Object $ KeyMap.delete (Key.fromText k) o
without _ v = v

es256Key :: IO JOSE.JWK
es256Key = JOSE.genJWK $ JOSE.ECGenParam JOSE.P_256

publicOf :: JOSE.JWK -> LByteString.ByteString
publicOf = maybe (error "no public key") Aeson.encode . publicKeySet

keyChecks :: [(String, IO Bool)]
keyChecks =
    [ ("keys: Ed25519 and P-256 public keys", accepts . publicOf =<< generateSigningKey) `andAlso` (accepts . publicOf =<< es256Key)
    , ("keys: a single public JWK", accepts . firstKey . publicOf =<< generateSigningKey)
    , ("keys: a private key is refused, alone or among others", refusesKey =<< generateSigningKey)
    , ("keys: a symmetric key is refused", refusesKey =<< JOSE.genJWK (JOSE.OctGenParam 32))
    , ("keys: an RSA key is refused", refusesKey . onlyPublic =<< JOSE.genJWK (JOSE.RSAGenParam 256))
    , ("keys: a P-384 key is refused", refusesKey . onlyPublic =<< JOSE.genJWK (JOSE.ECGenParam JOSE.P_384))
    , ("keys: an X25519 key is refused", refusesKey . onlyPublic =<< JOSE.genJWK (JOSE.OKPGenParam JOSE.X25519))
    , ("keys: a key for encryption, for signing only, or for another algorithm is refused", do
        key <- toJSON . onlyPublic <$> generateSigningKey
        pure $ all (isLeft . keysOf . (`withField` key)) [("use", "enc"), ("key_ops", toJSON ["sign" :: Text]), ("alg", "HS256"), ("alg", "ES256")])
    , pureCheck "keys: nothing, no key or not a key is refused" $
        all (isLeft . parseVerificationKeys) ["", "\n", "{}", "[]", "null", "{\"keys\":[]}", "{\"keys\":null}", "-----BEGIN PUBLIC KEY-----"]
    , ("signing: a public key is refused", isLeft . parseSigningKey . firstKey . publicOf <$> generateSigningKey)
    ]
  where
    andAlso (name, a) b = (name, (&&) <$> a <*> b)
    accepts = pure . isRight . parseVerificationKeys

    keysOf v = parseVerificationKeys $ Aeson.encode $ object ["keys" .= [v]]
    withField (k, v) (Object o) = Object $ KeyMap.insert k v o
    withField _ v = v

    refusesKey :: JOSE.JWK -> IO Bool
    refusesKey key = do
        good <- onlyPublic <$> generateSigningKey
        pure $ all (isLeft . parseVerificationKeys) [Aeson.encode key, Aeson.encode $ object ["keys" .= [good, key]]]

    onlyPublic key = case publicKeySet key of
        Just (JOSE.JWKSet [k]) -> k
        _ -> error "no public key"

    firstKey bytes = case Aeson.decode bytes of
        Just (JOSE.JWKSet (k : _)) -> Aeson.encode k
        _ -> error "no key"

-- | A token over any payload, signed with any algorithm.
signedWith :: JOSE.JWK -> JOSE.Alg -> Value -> IO ByteString
signedWith key alg payload = do
    signed <- JOSE.runJOSE $ JOSE.signJWS (Aeson.encode payload) $ Identity (JOSE.newJWSHeaderProtected alg, key)
    case signed of
        Left err -> error $ show (err :: JOSE.Error)
        Right jws -> pure $ LByteString.toStrict $ JOSE.encodeCompact (jws :: JOSE.CompactJWS JOSE.JWSHeader)

claimsJson :: POSIXTime -> [(Text, Value)] -> Value
claimsJson now changes = object [Key.fromText k .= v | (k, v) <- changes <> filter ((`notElem` map fst changes) . fst) base]
  where
    base =
        [ ("aud", "test")
        , ("nbf", at (-10))
        , ("exp", at 60)
        , ("microdns_grants", toJSON [grantJson []])
        ]
    at d = Number $ fromInteger $ floor now + d

data Setup = Setup {now :: POSIXTime, key :: JOSE.JWK, verifier :: Verifier}

setup :: IO Setup
setup = do
    key <- generateSigningKey
    Setup <$> getPOSIXTime <*> pure key <*> pure (verifierOf key)

verifierOf :: JOSE.JWK -> Verifier
verifierOf key = Verifier (either error id $ parseVerificationKeys $ publicOf key) "test"

-- | What the server says of a token signed as it should be, over these claims.
verdict :: (POSIXTime -> Value) -> IO (Either TokenError Claims)
verdict payload = do
    s <- setup
    verifyToken (verifier s) (now s) <$> signedWith (key s) JOSE.EdDSA (payload $ now s)

tokenChecks :: [(String, IO Bool)]
tokenChecks =
    [ ("token: a valid one", isRight <$> verdict (`claimsJson` []))
    , ("token: signed with ES256", do
        k <- es256Key
        t <- getPOSIXTime
        isRight . verifyToken (verifierOf k) t <$> signedWith k JOSE.ES256 (claimsJson t []))
    , ("token: minted ones verify", do
        s <- setup
        let claims = Claims ["test"] (fromInteger $ floor $ now s) (fromInteger $ floor $ now s + 60) (Just "id") [grantOf []]
        token <- either error id <$> mintToken (key s) claims
        pure $ verifyToken (verifier s) (now s) token == Right claims)
    , ("token: aud may be a list", isRight <$> verdict (`claimsJson` [texts "aud" ["other", "test"]]))
    , ("token: other claims do not matter", isRight <$> verdict (`claimsJson` [("sub", "me"), ("iss", "you")]))
    , ("token: expired", (== Left Expired) <$> verdict (\t -> claimsJson t [("exp", at t (-1))]))
    , ("token: expires on the second", do
        s <- setup
        token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("exp", at (now s) 60)]
        let end = fromInteger $ floor (now s) + 60
        pure $ isRight (verifyToken (verifier s) (end - 0.1) token) && verifyToken (verifier s) end token == Left Expired)
    , ("token: not yet valid", (== Left NotYetValid) <$> verdict (\t -> claimsJson t [("nbf", at t 30)]))
    , ("token: another audience", (== Left WrongAudience) <$> verdict (`claimsJson` [("aud", "other")]))
    , ("token: no audience in the list", (== Left WrongAudience) <$> verdict (`claimsJson` [texts "aud" []]))
    , ("token: another key", do
        s <- setup
        other <- generateSigningKey
        (== Left BadSignature) . verifyToken (verifier s) (now s) <$> signedWith other JOSE.EdDSA (claimsJson (now s) []))
    , ("token: the right algorithm of another kind of key", do
        s <- setup
        other <- es256Key
        (== Left BadSignature) . verifyToken (verifier s) (now s) <$> signedWith other JOSE.ES256 (claimsJson (now s) []))
    , ("token: alg none", do
        s <- setup
        (== Left AlgorithmRefused) . verifyToken (verifier s) (now s) <$> signedWith (key s) JOSE.None (claimsJson (now s) []))
    , ("token: HMAC with the public key as the secret", do
        s <- setup
        let secrets = [LByteString.toStrict $ publicOf $ key s, LByteString.toStrict $ Aeson.encode $ key s]
        tokens <- sequence [signedWith (JOSE.fromOctets secret) alg $ claimsJson (now s) [] | secret <- secrets, alg <- [JOSE.HS256, JOSE.HS384, JOSE.HS512]]
        pure $ all ((== Left AlgorithmRefused) . verifyToken (verifier s) (now s)) tokens)
    , ("token: RS256", do
        s <- setup
        rsa <- JOSE.genJWK $ JOSE.RSAGenParam 256
        (== Left AlgorithmRefused) . verifyToken (verifier s) (now s) <$> signedWith rsa JOSE.RS256 (claimsJson (now s) []))
    , ("token: claims of one with the signature of another", do
        s <- setup
        one <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) []
        two <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("sub", "me")]
        let spliced = case (Char8.split '.' one, Char8.split '.' two) of
                ([h, _, sig], [_, p, _]) -> ByteString.intercalate "." [h, p, sig]
                _ -> error "not three parts"
        pure $ verifyToken (verifier s) (now s) spliced == Left BadSignature)
    , ("token: truncated or not a token", do
        s <- setup
        token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) []
        let parts = Char8.split '.' token
            broken = ["", ".", "..", "a.b.c", "x", token <> ".", token <> "." <> token, ByteString.intercalate "." $ take 2 parts, ByteString.intercalate "." (take 2 parts) <> "."]
        pure $ all (isLeft . verifyToken (verifier s) (now s)) broken)
    , ("token: a payload that is not JSON claims", all badClaims <$> traverse (verdict . const) [Null, "text", toJSON [()]])
    ]
        <> [ ("token: bad claims, " <> name, badClaims <$> verdict payload)
           | (name, payload) <-
                [("no " <> Text.unpack k, \t -> without k $ claimsJson t []) | k <- ["aud", "nbf", "exp", "microdns_grants"]]
                    <> [ (Text.unpack k <> " is " <> show v, \t -> claimsJson t [(k, v)])
                       | (k, vs) <-
                            [ ("aud", [Null, Number 1])
                            , ("nbf", [Null, "0", Number (-1)])
                            , ("exp", [Null, "+inf", "9999999999", Number 1e300, Number 1e1000000])
                            , ("jti", [Null, "", Number 1])
                            , ("microdns_grants", [Null, toJSON ([] :: [Value]), grantJson [], toJSON [grantJson [], grantJson [("until", "x")]]])
                            ]
                       , v <- vs
                       ]
           ]
  where
    at t d = Number $ fromInteger $ floor t + d
    badClaims (Left (BadClaims _)) = True
    badClaims _ = False

bearer :: ByteString -> Credentials
bearer token = Credentials (Just $ "Bearer " <> Text.decodeUtf8 token) Nothing

-- | Asks to set a record with a token over some grants.
asking :: [Value] -> RecordType -> Maybe Text -> Text -> IO (Either AuthError (ActionAuthorized 'Set))
asking grants typ apex leaf = do
    s <- setup
    auth <- newAuthenticator (Just $ verifier s) Nothing
    token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("microdns_grants", toJSON grants)]
    authorizeSet auth (apexFromText "example.com") (bearer token) typ apex leaf

-- | Asks to delete a record with a token over some grants.
askingDelete :: [Value] -> RecordType -> Maybe Text -> Text -> IO (Either AuthError (ActionAuthorized 'Delete))
askingDelete grants typ apex leaf = do
    s <- setup
    auth <- newAuthenticator (Just $ verifier s) Nothing
    token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("microdns_grants", toJSON grants)]
    authorizeDelete auth (apexFromText "example.com") (bearer token) typ apex leaf

isError :: AuthError -> Either AuthError a -> Bool
isError err = either (== err) (const False)

requestChecks :: [(String, IO Bool)]
requestChecks =
    [ ("request: covered, the matched grant comes along", (== Right (ByGrant $ grantOf [])) . fmap authorizedBy <$> asking [grantJson [exact "other"], grantJson []] A Nothing "HOME")
    , ("request: the apex may be spelled out", isRight <$> asking [grantJson []] A (Just "EXAMPLE.com") "home")
    , ("request: another apex", notCovered <$> asking [grantJson []] A (Just "evil-example.com.") "home")
    , ("request: another name", notCovered <$> asking [grantJson []] A Nothing "work")
    , ("request: another type", notCovered <$> asking [grantJson []] TXT Nothing "home")
    , ("request: another action", notCovered <$> asking [grantJson [texts "actions" ["list", "delete"]]] A Nothing "home")
    , ("request: deleting wants the delete action", do
        refused <- askingDelete [grantJson []] A Nothing "home"
        allowed <- askingDelete [deleting []] A Nothing "HOME"
        pure $ notCovered refused && (authorizedBy <$> allowed) == Right (ByGrant $ grantOf [texts "actions" ["delete"]]))
    , ("request: deleting another name, type or apex", all notCovered <$> sequence [askingDelete [deleting []] A Nothing "work", askingDelete [deleting []] TXT Nothing "home", askingDelete [deleting []] A (Just "evil-example.com") "home"])
    , ("request: deleting a bad name", all (isError NameRefused) <$> traverse (askingDelete [deleting [suffix "@"]] A Nothing) ["", "a\\.home", "home.", "a.*"])
    , ("request: an HMAC cannot delete", do
        auth <- newAuthenticator Nothing (Just "unsafe")
        isError MethodDisabled <$> authorizeDelete auth (apexFromText "example.com") (Credentials Nothing $ Just $ hmacOf "home") A Nothing "home")
    , ("request: grants do not add up", notCovered <$> asking [grantJson [texts "types" ["TXT"]], grantJson [exact "work"]] A Nothing "home")
    , ("request: escapes, empty labels and stray wildcards", all (isError NameRefused) <$> traverse (asking [grantJson [suffix "@"]] A Nothing) ["", "a\\.home", "a..home", "home.", "a.*", "@", "a b"])
    , ("request: a bad apex", all (isError NameRefused) <$> traverse (\apex -> asking [grantJson [suffix "@"]] A (Just apex) "home") ["", ".", "example..com", "*.com"])
    , ("request: no credentials", isError NoCredentials <$> with (Credentials Nothing Nothing))
    , ("request: a token where tokens are not configured", isError MethodDisabled <$> with (Credentials (Just "Bearer x") Nothing))
    , ("request: a refused token is not made up for by an HMAC", isError MethodDisabled <$> with (Credentials (Just "bearer x") (Just $ hmacOf "example.com.home")))
    , ("request: another scheme leaves the HMAC alone", isRight <$> with (Credentials (Just "Basic x") (Just $ hmacOf "example.com.home")))
    ]
  where
    notCovered :: Either AuthError a -> Bool
    notCovered = isError NotCovered
    deleting changes = grantJson $ texts "actions" ["delete"] : changes
    with creds = do
        auth <- newAuthenticator Nothing (Just "unsafe")
        authorizeSet auth (apexFromText "example.com.") creds A (Just "example.com.") "home"

hmacOf :: ByteString -> Text
hmacOf = Text.decodeUtf8 . Base16.encode . SHA256.hmac "unsafe"

recordChecks :: [(String, IO Bool)]
recordChecks =
    [ ("record: at the authorized name", names "example.com." "home" $ \rr -> DNS.rrname rr == "home.example.com.")
    , ("record: data of another type is refused", do
        auth <- asking [grantJson []] A Nothing "home"
        pure $ either (const False) (isNothing . setting False (DNS.RD_TXT "x")) auth)
    , ("record: a token replaces its type only, even when it covers others", do
        auth <- asking [grantJson [texts "types" ["A", "AAAA", "TXT"]]] A Nothing "home"
        pure $ after False auth == Just [new, txt "home.example.com.", old "work.example.com."])
    , ("record: appending replaces nothing", do
        auth <- asking [grantJson []] A Nothing "home"
        pure $ after True auth == Just [new, old "HOME.example.com", txt "home.example.com.", old "work.example.com."])
    , ("record: an HMAC replaces every type", (== Just [new, old "work.example.com."]) . after False <$> byHmac)
    , ("record: an HMAC may append too", (== Just [new, old "HOME.example.com", txt "home.example.com.", old "work.example.com."]) . after True <$> byHmac)
    , ("record: a deletion is of the authorized name and type", do
        auth <- askingDelete [grantJson [texts "types" ["A", "TXT"], texts "actions" ["delete"]]] A Nothing "home"
        pure $ case auth of
            Right leave ->
                let (store, count) = deleteRecords leave Nothing 0 before
                    (same, none) = deleteRecords leave (Just address) 0 before
                 in count == 1 && Store.records 0 store == [txt "home.example.com.", old "work.example.com."] && none == 0 && Store.size same == 3
            Left _ -> False)
    , ("list: only what the grants cover", do
        s <- setup
        auth <- newAuthenticator (Just $ verifier s) Nothing
        token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("microdns_grants", toJSON [grantJson [suffix "dyn", texts "actions" ["list"]], grantJson [suffix "@"]])]
        result <- authorizeList auth $ bearer token
        let shown = [old "a.dyn.example.com.", old "*.dyn.EXAMPLE.com."]
            hidden = [txt "a.dyn.example.com.", old "a.evil-dyn.example.com.", old "a.dyn.evil-example.com.", old "b.example.com.", old "a\\.dyn.example.com."]
        pure $ either (const False) (\l -> listRecords l (shown <> hidden) == shown) result)
    , ("list: wants the list action", do
        s <- setup
        auth <- newAuthenticator (Just $ verifier s) Nothing
        token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) []
        isError NotCovered <$> authorizeList auth (bearer token))
    ]
  where
    address = DNS.RD_A "192.0.2.1"
    old name = DNS.ResourceRecord name DNS.A DNS.classIN 300 $ DNS.RD_A "192.0.2.9"
    txt name = DNS.ResourceRecord name DNS.TXT DNS.classIN 300 $ DNS.RD_TXT "x"

    new = DNS.ResourceRecord "home.example.com." DNS.A DNS.classIN 300 address

    setting appending value auth = setRecord auth appending Nothing value

    byHmac = do
        auth <- newAuthenticator Nothing (Just "unsafe")
        authorizeSet auth (apexFromText "example.com") (Credentials Nothing $ Just $ hmacOf "home") A Nothing "home"

    before = foldl stored Store.emptyStore [(A, old "HOME.example.com"), (TXT, txt "home.example.com."), (A, old "work.example.com.")]
    stored store (typ, rr) = either (error . show) id $ Store.insert Store.defaultLimits 0 Store.ReplacingSet typ Nothing rr store

    -- the records once the address is set
    after :: Bool -> Either AuthError (ActionAuthorized 'Set) -> Maybe [DNS.ResourceRecord]
    after appending auth = case setting appending address <$> auth of
        Right (Just (_, update)) -> either (const Nothing) (Just . Store.records 0) $ update Store.defaultLimits 0 before
        _ -> Nothing

    names apex leaf ok = do
        auth <- asking [grantJson []] A (Just apex) leaf
        pure $ case setting False address <$> auth of
            Right (Just (rr, _)) -> ok rr
            _ -> False

replayChecks :: [(String, IO Bool)]
replayChecks =
    [ ("replay: a jti is good once, on any route", do
        (s, auth) <- server
        token <- withId s "one"
        first' <- set auth token "home"
        again <- set auth token "home"
        listed <- authorizeList auth $ bearer token
        pure $ isRight first' && isError TokenReplayed again && isError TokenReplayed listed)
    , ("replay: a refused request does not use the token up", do
        (s, auth) <- server
        token <- withId s "one"
        refused <- set auth token "work"
        isRight <$> set auth token "home" >>= \ok -> pure $ ok && isError NotCovered refused)
    , ("replay: without a jti a token is good until it expires", do
        (s, auth) <- server
        token <- signedWith (key s) JOSE.EdDSA $ claimsJson (now s) []
        all isRight <$> traverse (set auth token) ["home", "home"])
    , ("replay: when the memory is full, new tokens are refused and old ones stay used", do
        (s, auth) <- server
        tokens <- traverse (withId s . Text.pack . show) [1 .. maxUsedTokens]
        ok <- all isRight <$> traverse (\t -> set auth t "home") tokens
        over <- (\t -> set auth t "home") =<< withId s "over"
        old <- set auth (tokens !! 0) "home"
        pure $ ok && isError TooManyUsedTokens over && isError TokenReplayed old)
    ]
  where
    server = do
        s <- setup
        (,) s <$> newAuthenticator (Just $ verifier s) Nothing
    withId :: Setup -> Text -> IO ByteString
    withId s i = signedWith (key s) JOSE.EdDSA $ claimsJson (now s) [("jti", String i), ("microdns_grants", toJSON [grantJson [texts "actions" ["set", "list"]]])]
    set auth token = authorizeSet auth (apexFromText "example.com") (bearer token) A Nothing

hmacChecks :: [(String, IO Bool)]
hmacChecks =
    [ ("hmac: over apex and leaf, as before", isRight <$> ask (Just "unsafe") (Just "example.com") (hmacOf "example.comhome"))
    , ("hmac: the apex is empty when the request has none", isRight <$> ask (Just "unsafe") Nothing (hmacOf "home"))
    , ("hmac: anything else is refused", all (isError HmacMismatch) <$> traverse (ask (Just "unsafe") Nothing) ["", "0", hmacOf "work", Text.toUpper $ hmacOf "home", Text.init $ hmacOf "home", hmacOf "home" <> "0"])
    , ("hmac: refused without a secret", isError MethodDisabled <$> ask Nothing Nothing (Text.decodeUtf8 $ Base16.encode $ SHA256.hmac "" "home"))
    , ("hmac: listing has its own message", do
        auth <- newAuthenticator Nothing (Just "unsafe")
        good <- authorizeList auth $ Credentials Nothing $ Just $ hmacOf "GET /registrations"
        bad <- authorizeList auth $ Credentials Nothing $ Just $ hmacOf "home"
        pure $ isRight good && isError HmacMismatch bad)
    ]
  where
    ask secret apex hmac = do
        auth <- newAuthenticator Nothing secret
        authorizeSet auth (apexFromText "example.com") (Credentials Nothing $ Just hmac) A apex "home"
