package io.phasetwo.keycloak.botprotection.verifier;

import java.util.List;
import java.util.Map;
import lombok.Builder;
import lombok.Value;

/** What a theme needs to render a vendor's widget, and the origins its CSP must allow. */
@Value
@Builder
public class WidgetSpec {
  String vendor;

  String siteKey;

  String action;

  String scriptUrl;

  /** Form field the widget posts its token in, e.g. {@code cf-turnstile-response}. */
  String fieldName;

  @Builder.Default Map<String, String> params = Map.of();

  /** Origins to add to {@code script-src}, {@code frame-src} and {@code connect-src}. */
  @Builder.Default List<String> cspOrigins = List.of();
}
