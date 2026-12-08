# EXPERIMENTAL FEATURES

The following features are experimental and should be used at your own risk.

When creating a credential offer, the following property in OpenAPI `CreateCredentialOfferRequest` is experimental and
not production ready.

* `tx_code_config`

Not setting `tx_code_config` keeps transaction-code functionality deactivated.

The new management endpoint is still being tested in end-to-end tests and may have unexpected behaviour.

* /management/api/credentials/v2/{credentialManagementId}
