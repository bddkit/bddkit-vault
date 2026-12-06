Feature: Transit
  Encryption as a service. Every key is named with <<run_id>>, so two runs that share one server do not meet, and every scenario destroys what it created.
  Rotation and the minimum decryption version change a key for every file that uses it: files of one run that share a key belong in a @serial chain (see the README). Here each scenario owns its key.

  Scenario: Personal data is encrypted, stored, read back and outlives a rotation
    # The approle instance's policy covers transit/*, so this scenario proves the examples policy as well as the steps.
    Given I use "approle" vault
    And I create vault transit key "app-pii-<<run_id>>"
    When I encrypt "ada@example.com" with vault transit key "app-pii-<<run_id>>" into "email_v1"
    Then vault transit ciphertext "<<email_v1>>" should use key version 1
    And vault transit key "app-pii-<<run_id>>" should decrypt "<<email_v1>>" to "ada@example.com"
    # A KV secret stands in for the column in the service's own database.
    When I write vault secret "secret/bddkit-vault/examples/<<run_id>>/customer" with:
      | field | value        |
      | email | <<email_v1>> |
    And I read vault secret "secret/bddkit-vault/examples/<<run_id>>/customer" field "email" into "stored"
    Then vault transit key "app-pii-<<run_id>>" should decrypt "<<stored>>" to "ada@example.com"
    When I decrypt "<<stored>>" with vault transit key "app-pii-<<run_id>>" into "email"
    Then variable "email" should be equal to "ada@example.com"
    When I rotate vault transit key "app-pii-<<run_id>>"
    Then variable "vault_transit_key_version" should be equal to "2"
    And vault transit key "app-pii-<<run_id>>" should have latest version 2
    When I encrypt "grace@example.com" with vault transit key "app-pii-<<run_id>>" into "email_v2"
    Then vault transit ciphertext "<<email_v2>>" should use key version 2
    And vault transit key "app-pii-<<run_id>>" should decrypt "<<email_v1>>" to "ada@example.com"
    And vault transit key "app-pii-<<run_id>>" should decrypt "<<email_v2>>" to "grace@example.com"
    When I destroy vault secret "secret/bddkit-vault/examples/<<run_id>>/customer"
    And I destroy vault transit key "app-pii-<<run_id>>"

  Scenario: Rewrap moves old data to the latest version, a raised minimum retires the old one
    Given I create vault transit key "rewrap-<<run_id>>"
    And I encrypt "ada@example.com" with vault transit key "rewrap-<<run_id>>" into "old"
    And I rotate vault transit key "rewrap-<<run_id>>"
    When I rewrap "<<old>>" with vault transit key "rewrap-<<run_id>>" into "new"
    Then vault transit ciphertext "<<new>>" should use key version 2
    And vault transit ciphertext "<<old>>" should use key version 1
    When I set vault transit key "rewrap-<<run_id>>" min decryption version to 2
    Then vault transit key "rewrap-<<run_id>>" should have min decryption version 2
    And vault transit key "rewrap-<<run_id>>" should not decrypt "<<old>>"
    And vault transit key "rewrap-<<run_id>>" should decrypt "<<new>>" to "ada@example.com"
    When I destroy vault transit key "rewrap-<<run_id>>"

  Scenario: A derived key decrypts only under the context it encrypted with
    Given I create vault transit key "derived-<<run_id>>" with:
      | field   | value |
      | derived | true  |
    When I encrypt "ada@example.com" with vault transit key "derived-<<run_id>>" into "ct" with context "tenant-a"
    Then vault transit key "derived-<<run_id>>" should decrypt "<<ct>>" to "ada@example.com" with context "tenant-a"
    And vault transit key "derived-<<run_id>>" should not decrypt "<<ct>>" with context "tenant-b"
    When I rotate vault transit key "derived-<<run_id>>"
    And I rewrap "<<ct>>" with vault transit key "derived-<<run_id>>" into "ct_v2" with context "tenant-a"
    Then vault transit ciphertext "<<ct_v2>>" should use key version 2
    When I decrypt "<<ct_v2>>" with vault transit key "derived-<<run_id>>" into "email" with context "tenant-a"
    Then variable "email" should be equal to "ada@example.com"
    # Decrypting a derived key's ciphertext with no context at all is a mistake in the scenario, not a refusal: fatal input, so it cannot sit in a passing example.
    When I destroy vault transit key "derived-<<run_id>>"

  Scenario: A context given to a key that is not derived changes nothing
    # The server ignores it, so a should-not-decrypt with a context on such a key fails as an ordinary assertion and cannot be shown passing here.
    Given I create vault transit key "plain-<<run_id>>"
    When I encrypt "ada@example.com" with vault transit key "plain-<<run_id>>" into "ct"
    Then vault transit key "plain-<<run_id>>" should decrypt "<<ct>>" to "ada@example.com"
    And vault transit key "plain-<<run_id>>" should decrypt "<<ct>>" to "ada@example.com" with context "ignored"
    When I destroy vault transit key "plain-<<run_id>>"

  Scenario: Create and ensure keys, strict and idempotent
    When I create vault transit key "managed-<<run_id>>" with:
      | field      | value             |
      | type       | chacha20-poly1305 |
      | exportable | true              |
    Then vault transit key "managed-<<run_id>>" should have latest version 1
    And vault transit key "managed-<<run_id>>" should have min decryption version 1
    # An existing key passes `ensure` without a table, or with one that equals its own parameters.
    When I ensure vault transit key "managed-<<run_id>>"
    And I ensure vault transit key "managed-<<run_id>>" with:
      | field      | value             |
      | type       | chacha20-poly1305 |
      | exportable | true              |
    And I ensure vault transit key "ensured-<<run_id>>"
    Then vault transit key "ensured-<<run_id>>" should have latest version 1
    When I destroy vault transit key "managed-<<run_id>>"
    And I destroy vault transit key "ensured-<<run_id>>"
