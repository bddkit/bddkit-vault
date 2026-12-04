Feature: Logins
  Every instance of examples/vault.yaml logs in when the run starts
  (`eager_init`); switching to it with `I use` only picks which already-live
  session a step uses. One write and one read per method is enough to prove
  the login actually produced a token the server accepts.

  Background:
    Given set variable "path" to "secret/bddkit-vault/examples/<<unique()>>/login"

  Scenario: AppRole
    Given I use "approle" vault
    When I write vault secret "<<path>>/approle" with:
      | field | value |
      | via   | approle |
    Then vault secret "<<path>>/approle" field "via" should be "approle"

  Scenario: JWT, with a pre-signed fixture and a static public key
    Given I use "jwt" vault
    When I write vault secret "<<path>>/jwt" with:
      | field | value |
      | via   | jwt   |
    Then vault secret "<<path>>/jwt" field "via" should be "jwt"

  Scenario: Kubernetes, the TokenReview call answered by Smocker
    Given I use "kubernetes" vault
    When I write vault secret "<<path>>/kubernetes" with:
      | field | value      |
      | via   | kubernetes |
    Then vault secret "<<path>>/kubernetes" field "via" should be "kubernetes"
