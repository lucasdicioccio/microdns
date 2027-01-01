{-# LANGUAGE OverloadedStrings #-}

{- | The dynamic records, as sets keyed by name and type. Names compare as in
the lookups: whatever the case, with or without a trailing dot.

A record may have an expiry. An expired record is never read, whether or not
'sweep' has removed it yet.
-}
module MicroDNS.RecordStore (
    -- * time
    Seconds,
    now,

    -- * store
    Store,
    emptyStore,
    records,
    size,
    sweep,

    -- * writing
    Limits (..),
    defaultLimits,
    Replacing (..),
    StoreError (..),
    insert,
    delete,
) where

import Data.Foldable (foldl')
import qualified Data.Map.Strict as Map
import Data.Maybe (mapMaybe)
import Data.Text (Text)
import GHC.Clock (getMonotonicTime)
import qualified Network.DNS as DNS

import MicroDNS.Handler (normalizeName)
import MicroDNS.Token (RecordType)

-- | A date on a clock that only goes forward, whatever is done to the host's.
type Seconds = Double

now :: IO Seconds
now = getMonotonicTime

-- | Never holds an empty set.
newtype Store = Store (Map.Map (Text, RecordType) [Stored])

data Stored = Stored
    { storedRecord :: DNS.ResourceRecord
    , storedExpiry :: Maybe Seconds
    }

emptyStore :: Store
emptyStore = Store Map.empty

{- | The records at a date, by name and type. The records of a set share one TTL
(RFC 2181), lowered when one of them expires sooner, so that caches do not
keep it for longer.
-}
records :: Seconds -> Store -> [DNS.ResourceRecord]
records date store = concatMap readSet $ Map.elems sets
  where
    Store sets = sweep date store

    readSet set =
        let left = minimum $ maxBound : mapMaybe (fmap (floor . subtract date) . storedExpiry) set
         in [rr{DNS.rrttl = fromIntegral $ min left (fromIntegral (DNS.rrttl rr) :: Int)} | Stored rr _ <- set]

-- | The number of records, expired ones included until they are swept.
size :: Store -> Int
size (Store sets) = foldl' (\n set -> n + length set) 0 sets

-- | Removes the records that are expired at a date.
sweep :: Seconds -> Store -> Store
sweep date (Store sets) = Store $ Map.mapMaybe (nonEmpty . filter alive) sets
  where
    alive = maybe True (> date) . storedExpiry

nonEmpty :: [a] -> Maybe [a]
nonEmpty [] = Nothing
nonEmpty xs = Just xs

data Limits = Limits
    { maxRecords :: Int
    -- ^ in the whole store
    , maxSetRecords :: Int
    -- ^ at one name and type, so that one client cannot fill the store alone
    }
    deriving (Show, Eq)

defaultLimits :: Limits
defaultLimits = Limits 10000 32

-- | What a new record takes the place of, besides one with the same data.
data Replacing
    = ReplacingNothing
    | -- | the records of its name and type
      ReplacingSet
    | -- | every record of its name
      ReplacingName
    deriving (Show, Eq)

data StoreError
    = TooManyRecords
    | TooManyValues
    deriving (Show, Eq)

-- | Adds a record with its expiry, if any. Over a limit, nothing changes.
insert :: Limits -> Seconds -> Replacing -> RecordType -> Maybe Seconds -> DNS.ResourceRecord -> Store -> Either StoreError Store
insert limits date replacing typ expiry rr store
    | length set > maxSetRecords limits = Left TooManyValues
    | size updated > maxRecords limits = Left TooManyRecords
    | otherwise = Right updated
  where
    Store sets = sweep date store
    name = normalizeName $ DNS.rrname rr

    kept = case replacing of
        ReplacingNothing -> Map.adjust (filter $ not . hasData (DNS.rdata rr)) (name, typ) sets
        ReplacingSet -> Map.delete (name, typ) sets
        ReplacingName -> foldr (\t -> Map.delete (name, t)) sets [minBound ..]

    set = Stored rr expiry : Map.findWithDefault [] (name, typ) kept
    updated = Store $ Map.insert (name, typ) set kept

{- | Removes the records of a name and type, or only the one with some data, and
says how many there were.
-}
delete :: Seconds -> DNS.Domain -> RecordType -> Maybe DNS.RData -> Store -> (Store, Int)
delete date name typ value store = (updated, size swept - size updated)
  where
    swept@(Store sets) = sweep date store
    updated = Store $ Map.update (nonEmpty . filter keeps) (normalizeName name, typ) sets
    keeps stored = maybe False (not . (`hasData` stored)) value

hasData :: DNS.RData -> Stored -> Bool
hasData value = (== value) . DNS.rdata . storedRecord
