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
