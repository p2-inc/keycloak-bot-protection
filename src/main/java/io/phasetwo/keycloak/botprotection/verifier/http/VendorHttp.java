package io.phasetwo.keycloak.botprotection.verifier.http;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.apache.http.NameValuePair;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.entity.UrlEncodedFormEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.message.BasicNameValuePair;
import org.apache.http.util.EntityUtils;

/**
 * Minimal POST helper for vendor calls. Applies a per-request timeout so a slow vendor cannot hold a
 * login request longer than configured, and closes the response but never the shared client.
 */
public final class VendorHttp {

  /**
   * A vendor response.
   *
   * @param status HTTP status code
   * @param body response body, empty when there is none
   */
  public record Response(int status, String body) {}

  private final Supplier<CloseableHttpClient> client;
  private final RequestConfig requestConfig;

  /**
   * Creates a helper.
   *
   * @param client supplies the HTTP client, normally Keycloak's shared one
   * @param timeout connect, pool-wait and read timeout applied to each request
   */
  public VendorHttp(Supplier<CloseableHttpClient> client, Duration timeout) {
    this.client = client;
    int ms = Math.toIntExact(timeout.toMillis());
    this.requestConfig =
        RequestConfig.custom()
            .setConnectTimeout(ms)
            .setConnectionRequestTimeout(ms)
            .setSocketTimeout(ms)
            .build();
  }

  /**
   * POSTs an {@code application/x-www-form-urlencoded} body. Null values are skipped.
   *
   * @param url target URL
   * @param params form parameters
   * @return the response
   * @throws IOException on connection failure or timeout
   */
  public Response postForm(String url, Map<String, String> params) throws IOException {
    List<NameValuePair> pairs = new ArrayList<>();
    params.forEach(
        (k, v) -> {
          if (v != null) pairs.add(new BasicNameValuePair(k, v));
        });
    HttpPost post = new HttpPost(url);
    post.setEntity(new UrlEncodedFormEntity(pairs, StandardCharsets.UTF_8));
    return execute(post);
  }

  /**
   * POSTs a JSON body.
   *
   * @param url target URL
   * @param json serialized JSON
   * @return the response
   * @throws IOException on connection failure or timeout
   */
  public Response postJson(String url, String json) throws IOException {
    HttpPost post = new HttpPost(url);
    post.setEntity(new StringEntity(json, ContentType.APPLICATION_JSON));
    return execute(post);
  }

  private Response execute(HttpPost post) throws IOException {
    post.setConfig(requestConfig);
    try (CloseableHttpResponse response = client.get().execute(post)) {
      String body =
          response.getEntity() == null
              ? ""
              : EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
      return new Response(response.getStatusLine().getStatusCode(), body);
    }
  }
}
