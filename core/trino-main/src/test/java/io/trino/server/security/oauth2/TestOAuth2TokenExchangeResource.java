/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.trino.server.security.oauth2;

import io.trino.server.ExternalUriInfo;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

public class TestOAuth2TokenExchangeResource
{
    @Test
    public void testPendingResponseUsesExternalTokenUri()
    {
        UUID authId = UUID.fromString("7dd9db55-0354-4a72-965e-0bdc64d09e89");
        UriInfo uriInfo = proxy(UriInfo.class, (instance, method, arguments) -> {
            if (method.getName().equals("getBaseUriBuilder")) {
                return UriBuilder.fromUri("https://trino.example.com/");
            }
            throw new UnsupportedOperationException(method.toString());
        });
        HttpHeaders httpHeaders = proxy(HttpHeaders.class, (instance, method, arguments) -> {
            if (method.getName().equals("getHeaderString")) {
                assertThat(arguments).containsExactly("X-Forwarded-Prefix");
                return "/proxy";
            }
            throw new UnsupportedOperationException(method.toString());
        });

        URI nextUri = OAuth2TokenExchangeResource.getExternalTokenUri(new ExternalUriInfo(uriInfo, httpHeaders), authId);
        assertThat(nextUri)
                .isEqualTo(URI.create("https://trino.example.com/proxy/oauth2/token/7dd9db55-0354-4a72-965e-0bdc64d09e89"));

        try (Response response = OAuth2TokenExchangeResource.pendingResponse(nextUri)) {
            assertThat(response.getEntity())
                    .isEqualTo("{\"nextUri\":\"https://trino.example.com/proxy/oauth2/token/7dd9db55-0354-4a72-965e-0bdc64d09e89\"}");
        }
    }

    private static <T> T proxy(Class<T> type, InvocationHandler invocationHandler)
    {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, invocationHandler));
    }
}
