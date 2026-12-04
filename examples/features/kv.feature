Feature: KV secrets
  Every assertion reads the server again on each attempt, so it can be polled.

  Background:
    Given set variable "path" to "secret/bddkit-vault/examples/<<unique()>>"

  Scenario: Write and read a secret
    When I write vault secret "<<path>>/user" with:
      | field  | value |
      | name   | Ada   |
      | active | true  |
    Then vault secret "<<path>>/user" should exist
    And vault secret "<<path>>/missing" should not exist
    And vault secret "<<path>>/user" field "name" should be "Ada"
    And vault secret "<<path>>/user" should contain:
      | field | value |
      | name  | Ada   |
    And vault secret "<<path>>/user" should contain JSON:
      """
      { "name": "Ada" }
      """
    And vault secret "<<path>>/user" should equal JSON:
      """
      { "name": "Ada", "active": "true" }
      """

  Scenario: Read into a variable
    When I write vault secret "<<path>>/config" with:
      | field | value   |
      | mode  | strict  |
      | retry | 3       |
    And I read vault secret "<<path>>/config" field "mode" into "mode"
    Then variable "mode" should be equal to "strict"
    When I read vault secret "<<path>>/config" into "config"
    Then variable "config" should contain JSON:
      """
      { "mode": "strict" }
      """

  Scenario: Patch, version and destroy (KV v2)
    When I write vault secret "<<path>>/doc" with:
      | field | value |
      | title | draft |
    Then vault secret "<<path>>/doc" should have version 1
    When I patch vault secret "<<path>>/doc" with:
      | field  | value     |
      | status | reviewed  |
    Then vault secret "<<path>>/doc" should have version 2
    And vault secret "<<path>>/doc" should contain:
      | field  | value    |
      | title  | draft    |
      | status | reviewed |
    And vault secret "<<path>>/doc" version 1 should contain:
      | field | value |
      | title | draft |
    When I destroy vault secret "<<path>>/doc"
    Then vault secret "<<path>>/doc" should not exist

  Scenario: Delete
    When I write vault secret "<<path>>/temp" with:
      | field | value |
      | kind  | scratch |
    And I delete vault secret "<<path>>/temp"
    Then vault secret "<<path>>/temp" should not exist
