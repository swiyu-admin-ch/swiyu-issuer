# Getting started with the SWIYU Generic Issuer (For integration use)

<div class="notice--danger">
  <h4 class="no_toc">Public Beta</h4>
  {{ notice-text | markdownify }}
</div>

This software, together with the other generic components provided, forms a collection of APIs allowing the issuance and
verification of verifiable credentials, as visualized in the image below.
Additional documentation can be found in this [GitHub repository](https://github.com/swiyu-admin-ch/swiyu-issuer).

> [!IMPORTANT]
> Please be advised that the current system and its operations are provided on a best-effort basis and will continue to
> evolve over time. The security of the system and its overall maturity remain under development.

[![ecosystem components](https://swiyu-admin-ch.github.io/assets/images/components.png)](https://swiyu-admin-ch.github.io/assets/images/components.png)

# Deployment instructions

The goal of this section is not only to successfully start your first issuer with Docker, but also to issue your first verifiable credential. To achieve this, the following prerequisites are required:

> [!IMPORTANT]
> Please make sure that you did the following steps before starting the deployment:
>
> - Registered yourself on the swiyu Service Portal
> - Registered yourself on the API self-service portal
> - Generated signing keys e.g. using the `didtoolbox.jar`
> - Generated a DID which is registered at least on the Base Registry
>
> The required steps are explained more thoroughly in
>
the [Base- and Trust Registry Cookbook](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/)

## Set the environment variables

A sample compose file for an entire setup of both components and a database can be found in [
`sample.compose.yml`](https://github.com/swiyu-admin-ch/swiyu-issuer/blob/main/sample.compose.yml) file. You will need
to configure a list of environment variables in the `.env` file.

| Name                                            | Description                                                                                                                                                                                                                                                                                              | Example                                                                                                                                                            |
|-------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `EXTERNAL_URL`                                  | An URL which is used to build the correct deeplink (You must provide the /oid4vci and .well-known endpoints at this) -> must use https-protocol and it must be reachable for the wallet otherwise the wallet will refuse to connect.                                                                     | `https://yourorganisation.com/yourissuer/...`                                                                                                                      |
| `SPRING_APPLICATION_NAME`                       | Name of your application                                                                                                                                                                                                                                                                                 | `My personal test issuer`                                                                                                                                          |
| `ISSUER_ID`                                     | The DID you created in the [onboarding process](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#3-create-your-first-did) the same value can be found and copied from the swiyu Service Portal > DID details > DID information `Identifier (DID)`                          | `did:webvh:QmejrSkusQgeM6FfA23L6NPoLy3N8aaiV6X5Ysvb47WSj8:identifier-reg.trust-infra.swiyu.admin.ch:api:v1:did:ff8eb859-6996-4e51-a976-be1ca584c124`               |
| `DID_STATUS_LIST_VERIFICATION_METHOD`           | The Verification Method, which can be taken from the [DID log response](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#3-create-your-first-did). The Verification Method must match the selected SIGNING_KEY! [onboarding process](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#32-generate-the-did-log)                                         | `did:webvh:QmejrSkusQgeM6FfA23L6NPoLy3N8aaiV6X5Ysvb47WSj8:identifier-reg.trust-infra.swiyu.admin.ch:api:v1:did:ff8eb859-6996-4e51-a976-be1ca584c124#assert-key-01` |
| `STATUS_LIST_KEY`                               | EC Private key can be taken from the generated keys (pem-files) from didtoolbox [Generate the DID Log](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#32-generate-the-did-log). You can use any generated key but its verification method must match the `DID_STATUS_LIST_VERIFICATION_METHOD`. | -----BEGIN EC PRIVATE KEY-----<br><for example private key from '.didtoolbox/assert-key-01'><br>-----END EC PRIVATE KEY-----<br>                                               |
| `SWIYU_PARTNER_ID`                              | The business partner id you created in the [swiyu Service Portal](https://portal.trust-infra.swiyu-int.admin.ch/) the same value can be found and copied from the swiyu Service Portal > DID details > Linked profile `Business partner ID`                                                              | `d33fab52-1657-4240-9189-97c33b949739`                                                                                                                             | 
| `SWIYU_STATUS_REGISTRY_CUSTOMER_KEY`| Customer key from [Status Registry API](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#23-save-your-tokens)           |                                                                                                                                                                                                                                                                                                 |
| `SWIYU_STATUS_REGISTRY_CUSTOMER_KEY`            | Status registry customer Key from [Status Registry API](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#23-save-your-tokens)                                                                                                                                              |                                                                                                                                                                    |
| `SWIYU_STATUS_REGISTRY_CUSTOMER_SECRET`         | Status registry customer Secret from [Status Registry API](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#23-save-your-tokens)                                                                                                                                           |                                                                                                                                                                    |
| `SWIYU_STATUS_REGISTRY_ACCESS_TOKEN`            | Status registry access token from [Status Registry API](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#23-save-your-tokens)                                                                                                                                              |                                                                                                                                                                    |
| `SWIYU_STATUS_REGISTRY_BOOTSTRAP_REFRESH_TOKEN` | Status registry refresh token from [Status Registry API](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#23-save-your-tokens)                                                                                                                                             |                                                                                                                                                                    |
| `SWIYU_STATUS_REGISTRY_TOKEN_URL`               | URL to refresh access token for status registry access (if you want to create a new token without UI interaction)                                                                                                                                                                                        | https://keymanager-prd.api.admin.ch/keycloak/realms/APIGW/protocol/openid-connect (for Sandbox and PROD)                                                           |
| `SWIYU_STATUS_REGISTRPY_API_URL`                | Status Registry Base URL                                                                                                                                                                                                              | https://status-reg-api.trust-infra.swiyu.admin.ch (for Sandbox)                                                                                                                                                                   |
| `SWIYU_TRUST_REGISTRY_API_URL`                  | Optional Trust Registry sidechannel API URL to fetch Identity Trust Statements (idTS) and Protected Issuance Authorization Trust Statements (piaTS). If not set, trust statement caching is disabled.                                                                                                                                                                                                                                                                                               |                                                                                                                                                                    |
| `DID_SDJWT_VERIFICATION_METHOD`                 | Verification method, which can be taken from the [DID log response](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#3-create-your-first-did). The Verification Method must match the selected SIGNING_KEY!                                                                                                                                                                          | did:webvh:QmejrSkusQgeM6FfA23L6NPoLy3N8aaiV6X5Ysvb47WSj8:identifier-reg.trust-infra.swiyu.admin.ch:api:v1:did:ff8eb859-6996-4e51-a976-be1ca584c124#assert-key-02   |
| `SDJWT_KEY`                                     | EC Private key can be taken from the generated keys (pem-files) from didtoolbox [Generate the DID Log](https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/#32-generate-the-did-log). You can use any generated key but its verification method must match the `DID_SDJWT_VERIFICATION_METHOD`.                                                        | -----BEGIN EC PRIVATE KEY-----<br><for example private key from '.didtoolbox/assert-key-01'><br>-----END EC PRIVATE KEY-----<br>                                                                                                                                                                   |

## Get started

> [!IMPORTANT]
> Please note that the default configuration of the issuer service is geared towards easily gaining experience with the
> verification process and is NOT intended for production use. For additional information on how to securely deploy the
> swiyu-issuer check out the [Deployment considerations](https://github.com/swiyu-admin-ch/swiyu-issuer/blob/main/README.md#deployment-considerations).

Preconditions:

- The environment variables are set as described in the section above.
- The metadata is provided in the `sample.compose.yml` file. It can be edited by changing `configs -> issuer_metadata -> content`. The named config issuer_metadata is defined with inline JSON content and is then mounted as /issuer_metadata.json inside the container.

Please note that the `sample.compose.yml` is intended to be used for testing with the [swiyu Sandbox Wallet](https://github.com/swiyu-admin-ch/eidch-android-wallet#swiyu-sandbox-wallet) app.

To run it, use for example Docker Compose:

```bash
docker compose -f sample.compose.yml up
```

A swiyu Sandbox Wallet for testing can be found here: <https://github.com/swiyu-admin-ch/eidch-android-wallet#swiyu-sandbox-wallet>

The provided images can be used with ARM based processors, but they are not optimized for ARM. To run it add `--platform linux/amd64` to the `docker compose` command. For optimized images for ARM based processors, please refer to the [Development instructions](#development-instructions) section below.

Once the service is deployed you can create your first verifiable credential (vc).

## Creating a verifiable credential

> [!TIP]
> For a detailed understanding of the issuance process please consult the [Issuance Process](https://github.com/swiyu-admin-ch/swiyu-issuer/blob/main/docs/issuance.md) or
> the [documentation](https://github.com/swiyu-admin-ch/swiyu-issuer/blob/main/docs/Architecture_generic_issuer.pdf).

Below you find an example for with the interactions needed with the issuer to issue a verifiable credential. The
following request can be performed by using the [swagger endpoint](http://localhost:8080/swagger-ui/index.html) for the
sample environment.

**Request**

> [!WARNING]
> The example below is only a bare minimum working example.

### 1. Create status list entry

First, you need to create a status list

```bash
curl -X 'POST' \
  'http://localhost:8080/management/api/status-list' \
  -H 'accept: */*' \
  -H 'Content-Type: application/json' \
  -d '{
  "type": "string",
  "maxLength": 100000,
  "config": {
    "bits": 2
  }
}'
```

With the response:

```json
{
    "id": "36f98a79-4be7-4978-bc46-071d8e40343a",
    "statusRegistryUrl": "your new $STATUS_REGISTRY_URL",
    "type": "TOKEN_STATUS_LIST",
    "maxListEntries": 100000,
    "remainingListEntries": 100000,
    "version": "1.0",
    "config": {
        "bits": 2
    }
}
```

> [!IMPORTANT]
> It's recommended to store the value of `"statusRegistryUrl"` response field, as it is needed in later steps and will
> be referenced as `$STATUS_REGISTRY_URL`.

More details about the status list creation can be found [here](https://github.com/swiyu-admin-ch/swiyu-issuer/blob/main/docs/issuance.md#create-status-list-entry).

### 2. Create an initial vc offer

```bash
curl -X 'POST' \
  'http://localhost:8080/management/api/credentials' \
  -H 'accept: application/json' \
  -H 'Content-Type: application/json' \
  -d '{
  "metadata_credential_supported_id": [
    "my-test-vc"
  ],
  "credential_subject_data": {
    "family_name": "Test",
    "given_name":"Test",
    "birth_date":"2026-01-01"
  },
  "offer_validity_seconds": 86400,
  "credential_valid_until": "2030-01-01T19:23:24Z",
  "credential_valid_from": "2025-01-01T18:23:24Z",
  "status_lists": [
    "$STATUS_REGISTRY_URL"
  ]
}'
```

With the response:

The request above should produce the following response (the placeholders `${CREDENTIAL_ID}` and
`${SWIYU_OFFER_DEEPLINK}` denote concrete values):

```json
{
    "management_id": "${CREDENTIAL_ID}",
    "offer_deeplink": "${SWIYU_OFFER_DEEPLINK}"
}
```

## Update status

You can set the following status: `CANCELLED`, `READY`, `ISSUED`, `SUSPENDED`, `REVOKED`. For additional details about
the status check
the [documentation](https://github.com/swiyu-admin-ch/swiyu-issuer?tab=readme-ov-file#credential-status).
Using the Issuer Management service the status can be updated

<div class="notice--warning">
  ⚙️ Please, ensure the shell variable <code>CREDENTIAL_ID</code> has been set accordingly (see above).
</div>

```bash
curl -X 'PATCH' http://localhost:8080/management/api/credentials/${CREDENTIAL_ID}/status?credentialStatus=CANCELLED
```

The response then looks like:

```json
{
    "id": "$CREDENTIAL_ID",
    "status": "CANCELLED"
}
```

# Development instructions

Instructions for the development of the swiyu Generic Issuer can be found in
the [GitHub repository](https://github.com/swiyu-admin-ch/swiyu-issuer?tab=readme-ov-file#development).

## Create Images for ARM based processors

In order to optimize the image for ARM based systems, you first have to check out
the [repository](https://github.com/swiyu-admin-ch/swiyu-issuer).

Run the following command in the repository to create a local image of the service:

```bash
./mvnw install:install-file -Dfile=lib/primusX-java11-2.4.4.jar -DgroupId=com.securosys.primus -DartifactId=jce -Dversion=2.4.4 -Dpackaging=jar spring-boot:build-image
```

# Testing your instance

We provide a [test application](https://github.com/swiyu-admin-ch/swiyu-generic-application-test) for running end-to-end
tests and a [test wallet](https://github.com/swiyu-admin-ch/swiyu-generic-test-wallet) to validate your instance of the
generic components.

# Your Feedback?

We would be pleased if you spend about 3 additional minutes and give us feedback on the swiyu Public Beta Trust
Infrastructure and your onboarding process! With Public Beta, we want to give ecosystem stakeholders the opportunity to
gain initial experience and build their own use cases on the trust infrastructure of the future e-ID.
Your [feedback](https://findmind.ch/c/feedback_publicbeta_infr_en) will help us to further develop and improve the
touchpoints, and we greatly appreciate your support.
