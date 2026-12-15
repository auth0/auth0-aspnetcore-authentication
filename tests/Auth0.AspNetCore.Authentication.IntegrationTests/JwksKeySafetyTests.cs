using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Auth0.AspNetCore.Authentication.IntegrationTests.Builders;
using Auth0.AspNetCore.Authentication.IntegrationTests.Extensions;
using Auth0.AspNetCore.Authentication.IntegrationTests.Infrastructure;
using Auth0.AspNetCore.Authentication.IntegrationTests.Utils;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Auth0.AspNetCore.Authentication.IntegrationTests;

/// <summary>
/// An RS256 token has to keep verifying, and a tampered one has to keep being rejected, when the key list
/// the authority publishes holds, next to the RSA key, `AKP` keys (the JOSE key type of ML-DSA) and keys of a type
/// nobody knows. A verifier that fails on such a key list would fail every token of a tenant that publishes them.
///
/// These tests need no ML-DSA support: where the runtime has it (<see cref="MLDsa.IsSupported"/>) the `AKP` keys
/// are real ML-DSA public keys, elsewhere they are placeholder bytes of the right size. Tampered tokens are only
/// asserted to be rejected, not with which error, as that differs between IdentityModel versions.
/// </summary>
public class JwksKeySafetyTests
{
    private const string RsaKeyId = "rsa-key";

    private static readonly Dictionary<string, string> KeyLists = BuildKeyLists();

    public static IEnumerable<object[]> KeyListNames => KeyLists.Keys.Select(name => new object[] { name });

    public static IEnumerable<object[]> KeyListNamesAndKid =>
        KeyLists.Keys.SelectMany(name => new[] { new object[] { name, true }, new object[] { name, false } });

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task IdToken_Flow_Accepts_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LoginAsync(keyList, tokenHasKid, tamper: false, codeFlow: false))
            .Should().BeTrue("an RS256 ID token must verify with the key list '{0}'", keyList);
    }

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task IdToken_Flow_Rejects_Tampered_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LoginAsync(keyList, tokenHasKid, tamper: true, codeFlow: false))
            .Should().BeFalse("a tampered ID token must be rejected with the key list '{0}'", keyList);
    }

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task Code_Flow_Accepts_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LoginAsync(keyList, tokenHasKid, tamper: false, codeFlow: true))
            .Should().BeTrue("an RS256 ID token must verify with the key list '{0}'", keyList);
    }

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task Code_Flow_Rejects_Tampered_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LoginAsync(keyList, tokenHasKid, tamper: true, codeFlow: true))
            .Should().BeFalse("a tampered ID token must be rejected with the key list '{0}'", keyList);
    }

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task BackchannelLogout_Accepts_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LogoutAsync(keyList, tokenHasKid, tamper: false))
            .Should().Be(HttpStatusCode.OK, "an RS256 logout token must verify with the key list '{0}'", keyList);
    }

    [Theory]
    [MemberData(nameof(KeyListNamesAndKid))]
    public async Task BackchannelLogout_Rejects_Tampered_RS256_Token(string keyList, bool tokenHasKid)
    {
        (await LogoutAsync(keyList, tokenHasKid, tamper: true))
            .Should().Be(HttpStatusCode.BadRequest, "a tampered logout token must be rejected with the key list '{0}'", keyList);
    }

    /// <summary>
    /// Logs in with an ID token signed by the RSA key and returns whether a session was established.
    /// An exception thrown by the handler or a response without a session both count as rejected.
    /// </summary>
    private static async Task<bool> LoginAsync(string keyList, bool tokenHasKid, bool tamper, bool codeFlow)
    {
        var configuration = TestConfiguration.GetConfiguration();
        var domain = configuration["Auth0:Domain"];
        var clientId = configuration["Auth0:ClientId"];
        var idToken = "";

        var mockHandler = new OidcMockBuilder()
            .MockOpenIdConfig()
            .MockJwks(KeyLists[keyList])
            .MockToken(() => idToken)
            .Build();

        Action<Auth0WebAppWithAccessTokenOptions> withAccessToken = null;
        if (codeFlow)
        {
            withAccessToken = opt => { opt.Audience = "http://local.auth0"; };
        }

        using var server = TestServerBuilder.CreateServer(
            opt =>
            {
                opt.Backchannel = new HttpClient(mockHandler.Object);
                if (codeFlow)
                {
                    opt.ResponseType = "code";
                    opt.ClientSecret = "123";
                }
            },
            withAccessToken);
        using var client = server.CreateClient();

        var loginResponse = await client.SendAsync($"{TestServerBuilder.Host}/{TestServerBuilder.Login}");
        var setCookie = Assert.Single(loginResponse.Headers, h => h.Key == "Set-Cookie");
        var queryParameters = UriUtils.GetQueryParams(loginResponse.Headers.Location);
        var nonce = queryParameters["nonce"];
        var state = queryParameters["state"];

        idToken = CreateToken(
            tokenHasKid,
            tamper,
            new Dictionary<string, object>
            {
                ["iss"] = $"https://{domain}/",
                ["aud"] = clientId,
                ["sub"] = "auth0|1",
                ["name"] = "Test User",
                ["nonce"] = nonce,
            });

        HttpRequestMessage callback;
        if (codeFlow)
        {
            callback = new HttpRequestMessage(HttpMethod.Get, $"{TestServerBuilder.Host}/{TestServerBuilder.Callback}?state={state}&code=123");
        }
        else
        {
            callback = new HttpRequestMessage(HttpMethod.Post, $"{TestServerBuilder.Host}/{TestServerBuilder.Callback}")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["state"] = state, ["id_token"] = idToken }),
            };
        }

        HttpResponseMessage callbackResponse;
        try
        {
            // Pass along the Set-Cookies to ensure `Nonce` and `Correlation` cookies are set.
            callbackResponse = await client.SendAsync(callback, setCookie.Value);
        }
        catch (Exception)
        {
            return false;
        }

        if (!callbackResponse.Headers.TryGetValues("Set-Cookie", out var sessionCookies))
        {
            return false;
        }

        var process = await client.SendAsync($"{TestServerBuilder.Host}/{TestServerBuilder.Process}", sessionCookies);
        var body = await process.Content.ReadAsStringAsync();

        return JsonDocument.Parse(body).RootElement.GetProperty("Name").GetString() == "Test User";
    }

    /// <summary>Posts an RS256 logout token to the back-channel logout endpoint and returns the status code.</summary>
    private static async Task<HttpStatusCode> LogoutAsync(string keyList, bool tokenHasKid, bool tamper)
    {
        var configuration = TestConfiguration.GetConfiguration();
        var domain = configuration["Auth0:Domain"];
        var clientId = configuration["Auth0:ClientId"];

        var mockHandler = new OidcMockBuilder()
            .MockOpenIdConfig()
            .MockJwks(KeyLists[keyList])
            .Build();

        using var server = TestServerBuilder.CreateServer(
            opt => { opt.Backchannel = new HttpClient(mockHandler.Object); }, null, false, false, false, null, true);
        using var client = server.CreateClient();

        var logoutToken = CreateToken(
            tokenHasKid,
            tamper,
            new Dictionary<string, object>
            {
                ["iss"] = $"https://{domain}/",
                ["aud"] = clientId,
                ["sub"] = "auth0|1",
                ["sid"] = "sid",
                ["jti"] = Guid.NewGuid().ToString(),
                ["events"] = new Dictionary<string, object> { ["http://schemas.openid.net/event/backchannel-logout"] = new { } },
            });

        using var request = new HttpRequestMessage(HttpMethod.Post, $"{TestServerBuilder.Host}/backchannel-logout")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = logoutToken }),
        };
        using var response = await client.SendAsync(request);

        return response.StatusCode;
    }

    /// <summary>
    /// Creates an RS256 JWT signed with the private key behind the RSA key of the test key list (`jwks.json`).
    /// </summary>
    private static string CreateToken(bool withKid, bool tamper, Dictionary<string, object> claims)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        claims["iat"] = now;
        claims["exp"] = now + 600;

        var header = new Dictionary<string, object> { ["alg"] = "RS256", ["typ"] = "JWT" };
        if (withKid)
        {
            header["kid"] = RsaKeyId;
        }

        var signingInput = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(header))
            + "." + Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(claims));

        using var rsa = LoadRsaKey();
        var signature = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (tamper)
        {
            signature[10] ^= 1;
        }

        return signingInput + "." + Base64UrlEncoder.Encode(signature);
    }

    private static RSA LoadRsaKey()
    {
        var key = LoadRsaJwk();
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(key.N),
            Exponent = Base64UrlEncoder.DecodeBytes(key.E),
            D = Base64UrlEncoder.DecodeBytes(key.D),
            P = Base64UrlEncoder.DecodeBytes(key.P),
            Q = Base64UrlEncoder.DecodeBytes(key.Q),
            DP = Base64UrlEncoder.DecodeBytes(key.DP),
            DQ = Base64UrlEncoder.DecodeBytes(key.DQ),
            InverseQ = Base64UrlEncoder.DecodeBytes(key.QI),
        });

        return rsa;
    }

    private static JsonWebKey LoadRsaJwk()
    {
        var resourceName = "Auth0.AspNetCore.Authentication.IntegrationTests.jwks.json";
        using var stream = typeof(Startup).Assembly.GetManifestResourceStream(resourceName);
        using var reader = new StreamReader(stream);

        return new JsonWebKeySet(reader.ReadToEnd()).Keys[0];
    }

    private static Dictionary<string, string> BuildKeyLists()
    {
        var rsaJwk = LoadRsaJwk();
        object Rsa() => new Dictionary<string, object>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = "RS256",
            ["kid"] = RsaKeyId,
            ["n"] = rsaJwk.N,
            ["e"] = rsaJwk.E,
        };

        var akp44 = AkpKey("ML-DSA-44", withKid: true);
        var akp65 = AkpKey("ML-DSA-65", withKid: true);
        var akp87 = AkpKey("ML-DSA-87", withKid: true);
        var akp44NoKid = AkpKey("ML-DSA-44", withKid: false);
        var akp65NoKid = AkpKey("ML-DSA-65", withKid: false);
        var akp87NoKid = AkpKey("ML-DSA-87", withKid: false);
        object Unknown() => new Dictionary<string, object>
        {
            ["kty"] = "XYZ",
            ["use"] = "sig",
            ["alg"] = "FOO",
            ["kid"] = "unknown-key",
            ["foo"] = "bar",
        };

        var lists = new Dictionary<string, object[]>
        {
            ["RSA only (control)"] = new[] { Rsa() },
            ["RSA, AKP, unknown"] = new[] { Rsa(), akp65, Unknown() },
            ["AKP, RSA, unknown"] = new[] { akp65, Rsa(), Unknown() },
            ["unknown, AKP, RSA"] = new[] { Unknown(), akp65, Rsa() },
            ["AKP without kid, RSA, unknown"] = new[] { akp65NoKid, Rsa(), Unknown() },
            ["RSA, AKP without kid, unknown"] = new[] { Rsa(), akp65NoKid, Unknown() },
            ["RSA, 3x AKP, unknown"] = new[] { Rsa(), akp44, akp65, akp87, Unknown() },
            ["3x AKP reversed, RSA, unknown"] = new[] { akp87, akp65, akp44, Rsa(), Unknown() },
            ["unknown, 3x AKP, RSA"] = new[] { Unknown(), akp44, akp65, akp87, Rsa() },
            ["RSA, 3x AKP without kid, unknown"] = new[] { Rsa(), akp44NoKid, akp65NoKid, akp87NoKid, Unknown() },
            ["3x AKP without kid, RSA, unknown"] = new[] { akp44NoKid, akp65NoKid, akp87NoKid, Rsa(), Unknown() },
        };

        return lists.ToDictionary(l => l.Key, l => JsonSerializer.Serialize(new { keys = l.Value }));
    }

    private static object AkpKey(string alg, bool withKid)
    {
        var key = new Dictionary<string, object>
        {
            ["kty"] = "AKP",
            ["use"] = "sig",
            ["alg"] = alg,
            ["pub"] = Base64UrlEncoder.Encode(AkpPublicKey(alg)),
        };
        if (withKid)
        {
            key["kid"] = alg;
        }

        return key;
    }

    private static byte[] AkpPublicKey(string alg)
    {
        var (algorithm, size) = alg switch
        {
            "ML-DSA-44" => (MLDsaAlgorithm.MLDsa44, 1312),
            "ML-DSA-65" => (MLDsaAlgorithm.MLDsa65, 1952),
            _ => (MLDsaAlgorithm.MLDsa87, 2592),
        };

        if (MLDsa.IsSupported)
        {
            using var key = MLDsa.GenerateKey(algorithm);
            return key.ExportMLDsaPublicKey();
        }

        // Where the runtime has no ML-DSA, a placeholder of the right size stands in for the public key.
        return Enumerable.Range(0, size).Select(i => (byte)(i * 31 + 7)).ToArray();
    }
}
