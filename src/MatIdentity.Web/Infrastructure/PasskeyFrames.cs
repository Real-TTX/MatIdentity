using System.Text.Json;

namespace MatIdentity.Web.Infrastructure;

/// <summary>
/// Passkeys in the window of an app that may frame MatIdentity (MatOS). Fido2NetLib has one list for the origin a passkey was used at and for the page around the
/// frame, so the origins of <c>MAT_FRAME_ANCESTORS</c> are in it. This check keeps the first one strict: a passkey counts only when a page of MatIdentity itself asked
/// for it, also where the two differ only in the port (<c>localhost</c>) and the browser would let the other page ask.
/// </summary>
public static class PasskeyFrames
{
    /// <summary>Was the passkey used at <paramref name="ownOrigin"/>? <paramref name="clientDataJson"/> is what the browser signed (<c>origin</c>).</summary>
    public static bool MadeAt(string ownOrigin, byte[]? clientDataJson)
    {
        if (clientDataJson is null)
        {
            return false;
        }

        try
        {
            using var data = JsonDocument.Parse(clientDataJson);
            return data.RootElement.ValueKind == JsonValueKind.Object
                && data.RootElement.TryGetProperty("origin", out var origin) && origin.ValueKind == JsonValueKind.String
                && Uri.TryCreate(origin.GetString(), UriKind.Absolute, out var made)
                && Uri.TryCreate(ownOrigin, UriKind.Absolute, out var own)
                && string.Equals(made.GetLeftPart(UriPartial.Authority), own.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
