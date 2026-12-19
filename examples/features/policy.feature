Feature: ACL policies
  A scenario puts the policies it needs into place and removes them afterwards. Policies are global to the server: every name carries <<run_id>>, so two runs that share one server do not meet, and every scenario deletes what it created.
  The main instance holds the root token, which is what may manage policies (the approle instances' policy does not).

  Scenario: A policy is created, kept as it is on a second ensure, and deleted
    Given I use "main" vault
    When I create vault policy "billing-<<run_id>>":
      """
      path "secret/data/billing/*" { capabilities = ["read", "list"] }
      """
    # The same text, spread over other lines, is the same policy.
    And I ensure vault policy "billing-<<run_id>>":
      """
      path "secret/data/billing/*" {
        capabilities = ["read", "list"]
      }
      """
    And I delete vault policy "billing-<<run_id>>"
    Then I ensure vault policy "billing-<<run_id>>" is absent

  Scenario: Ensure creates a missing policy and absent is a pass when it is already gone
    Given I use "main" vault
    When I ensure vault policy "shop-<<run_id>>":
      """
      path "secret/data/shop/*" { capabilities = ["read"] }
      """
    And I ensure vault policy "shop-<<run_id>>" is absent
    Then I ensure vault policy "shop-<<run_id>>" is absent

  Scenario: A narrow role may do what its policy lists and nothing else
    # The billing role's policy (examples/setup.sh) is what a real service would hold: read under secret/billing, list its metadata, encrypt with one key. No scenario can attach a policy to a role and have this token see it, since the plugin logs in when the run starts and renews only late in a lease.
    Given I use "billing" vault
    Then vault should allow "read" on "secret/billing/stripe"
    And vault should allow "list" on "secret/billing/stripe"
    And vault should allow "read, list" on "secret/billing/stripe"
    And vault should deny "create, update, delete" on "secret/billing/stripe"
    # Another team's path: nothing at all.
    And vault should deny all of "read, list" on "secret/shop/db"

  Scenario: An encrypt-only service, checked on transit paths
    Given I use "billing" vault
    Then vault should allow "update" on "transit/encrypt/billing"
    And vault should deny "update" on "transit/decrypt/billing"
    And vault should deny "update" on "transit/keys/billing"

  Scenario: The root token may do everything, so every allow passes
    # The server answers "root" for it, which the plugin reads as every capability.
    Given I use "main" vault
    Then vault should allow "sudo" on "sys/policies/acl/anything"
    And vault should allow "read, update, delete" on "secret/billing/stripe"
