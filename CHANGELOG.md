# Revision history for microdns

## Unreleased

* Wildcard records (RFC 4592): a leftmost `*` label is accepted in zone files
  (`A *.tun.example.com. 192.0.2.1`) and in registration subzones, and answers
  any name below it that has no records of its own.
* Names in lookups compare case-insensitively with or without a trailing dot.

## 0.1.0.0 -- YYYY-mm-dd

* First version. Released on an unsuspecting world.
