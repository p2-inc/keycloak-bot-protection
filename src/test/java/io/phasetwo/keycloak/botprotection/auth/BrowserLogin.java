package io.phasetwo.keycloak.botprotection.auth;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Drives the browser flow over plain HTTP, the way a scripted attacker does: no JavaScript, no
 * static assets. Never follows redirects.
 *
 * <p>Keeps its own cookie jar: Keycloak marks its session cookies {@code Secure}, and Java's
 * CookieManager will not send those over the plain HTTP the test container serves (browsers treat
 * localhost as secure, so they do).
 */
final class BrowserLogin {

  static final String REDIRECT_URI = "http://localhost/cb";
  private static final Pattern FORM_ACTION =
      Pattern.compile("action=\"([^\"]*login-actions/[^\"]*)\"");

  private final HttpClient http =
      HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
  private final Map<String, String> cookies = new LinkedHashMap<>();
  private final String authUrl;
  private final String realm;
  private final String clientId;

  BrowserLogin(String authUrl, String realm, String clientId) {
    this.authUrl = authUrl;
    this.realm = realm;
    this.clientId = clientId;
  }

  /** Opens the authorization endpoint and returns the login page. */
  HttpResponse<String> start() throws IOException, InterruptedException {
    String url =
        authUrl
            + "/realms/"
            + realm
            + "/protocol/openid-connect/auth?response_type=code&scope=openid&client_id="
            + encode(clientId)
            + "&redirect_uri="
            + encode(REDIRECT_URI);
    return send(HttpRequest.newBuilder(URI.create(url)).GET());
  }

  /** GETs a URL, following up to five same-server redirects. */
  HttpResponse<String> open(URI url) throws IOException, InterruptedException {
    HttpResponse<String> response = send(HttpRequest.newBuilder(url).GET());
    for (int i = 0; i < 5 && response.statusCode() == 302; i++) {
      URI next = response.uri().resolve(response.headers().firstValue("Location").orElseThrow());
      if (next.toString().startsWith(REDIRECT_URI)) break;
      response = send(HttpRequest.newBuilder(next).GET());
    }
    return response;
  }

  /** Follows the first link on the page whose URL contains the fragment. */
  HttpResponse<String> follow(HttpResponse<String> page, String fragment)
      throws IOException, InterruptedException {
    Matcher m =
        Pattern.compile("href=\"([^\"]*" + Pattern.quote(fragment) + "[^\"]*)\"")
            .matcher(page.body());
    if (!m.find()) throw new AssertionError("No link containing " + fragment + " on page");
    String href = m.group(1).replace("&amp;", "&");
    URI target = page.uri().resolve(href);
    return send(HttpRequest.newBuilder(target).GET());
  }

  /** Posts the given fields to the form on the page. */
  HttpResponse<String> submit(HttpResponse<String> page, Map<String, String> fields)
      throws IOException, InterruptedException {
    String body =
        fields.entrySet().stream()
            .map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
            .collect(Collectors.joining("&"));
    return send(
        HttpRequest.newBuilder(page.uri().resolve(formAction(page.body())))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body)));
  }

  private HttpResponse<String> send(HttpRequest.Builder request)
      throws IOException, InterruptedException {
    if (!cookies.isEmpty()) {
      request.header(
          "Cookie",
          cookies.entrySet().stream()
              .map(e -> e.getKey() + "=" + e.getValue())
              .collect(Collectors.joining("; ")));
    }
    HttpResponse<String> response =
        http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    for (String header : response.headers().allValues("set-cookie")) {
      String pair = header.split(";", 2)[0];
      int eq = pair.indexOf('=');
      if (eq <= 0) continue;
      String name = pair.substring(0, eq).trim();
      String value = pair.substring(eq + 1).trim();
      if (value.isEmpty() || header.toLowerCase().contains("max-age=0")) cookies.remove(name);
      else cookies.put(name, value);
    }
    return response;
  }

  static String formAction(String html) {
    Matcher m = FORM_ACTION.matcher(html);
    if (!m.find()) throw new AssertionError("No login-actions form on page:\n" + html);
    return m.group(1).replace("&amp;", "&");
  }

  static boolean redirectedToClient(HttpResponse<String> response) {
    return response.statusCode() == 302
        && response.headers().firstValue("Location").orElse("").startsWith(REDIRECT_URI)
        && response.headers().firstValue("Location").orElse("").contains("code=");
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
