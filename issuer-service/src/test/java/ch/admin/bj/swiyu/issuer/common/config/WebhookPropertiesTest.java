package ch.admin.bj.swiyu.issuer.common.config;

import ch.admin.bj.swiyu.issuer.common.exception.ConfigurationException;
import org.junit.jupiter.api.Test;

import static ch.admin.bj.swiyu.issuer.common.config.WebhookProperties.AuthType.BASIC;
import static ch.admin.bj.swiyu.issuer.common.config.WebhookProperties.AuthType.NONE;
import static ch.admin.bj.swiyu.issuer.common.config.WebhookProperties.AuthType.OAUTH2;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WebhookPropertiesTest {

    @Test
    void infersNoneWhenNothingIsConfigured() {
        var properties = new WebhookProperties();

        properties.initAuth();

        assertThat(properties.getAuth().getType()).isEqualTo(NONE);
        assertThat(properties.getAuth().getOauth2().getRegistrationId()).isEqualTo("webhook");
    }

    @Test
    void infersBasicFromLegacyApiKeyProperties() {
        var properties = new WebhookProperties();
        properties.setApiKeyHeader("x-api-key");
        properties.setApiKeyValue("secret");

        properties.initAuth();

        assertThat(properties.getAuth().getType()).isEqualTo(BASIC);
        assertThat(properties.getAuth().getBasic().getHeader()).isEqualTo("x-api-key");
        assertThat(properties.getAuth().getBasic().getValue()).isEqualTo("secret");
    }

    @Test
    void nestedBasicPropertiesWinOverLegacyProperties() {
        var properties = new WebhookProperties();
        properties.setApiKeyHeader("legacy-header");
        properties.setApiKeyValue("legacy-value");
        properties.getAuth().getBasic().setHeader("nested-header");
        properties.getAuth().getBasic().setValue("nested-value");

        properties.initAuth();

        assertThat(properties.getAuth().getType()).isEqualTo(BASIC);
        assertThat(properties.getAuth().getBasic().getHeader()).isEqualTo("nested-header");
        assertThat(properties.getAuth().getBasic().getValue()).isEqualTo("nested-value");
    }

    @Test
    void keepsExplicitAuthType() {
        var properties = new WebhookProperties();
        properties.getAuth().setType(OAUTH2);
        properties.getAuth().getOauth2().setRegistrationId("custom");

        properties.initAuth();

        assertThat(properties.getAuth().getType()).isEqualTo(OAUTH2);
        assertThat(properties.getAuth().getOauth2().getRegistrationId()).isEqualTo("custom");
    }

    @Test
    void explicitNoneWinsOverConfiguredApiKeyHeader() {
        var properties = new WebhookProperties();
        properties.setApiKeyHeader("x-api-key");
        properties.setApiKeyValue("secret");
        properties.getAuth().setType(NONE);

        properties.initAuth();

        assertThat(properties.getAuth().getType()).isEqualTo(NONE);
    }

    @Test
    void rejectsBasicWithoutValue() {
        var properties = new WebhookProperties();
        properties.getAuth().setType(BASIC);
        properties.getAuth().getBasic().setHeader("x-api-key");

        assertThatThrownBy(properties::initAuth)
                .isInstanceOf(ConfigurationException.class)
                .hasMessageContaining("webhook.auth.basic.header and webhook.auth.basic.value");
    }
}
