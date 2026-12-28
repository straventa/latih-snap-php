<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/** The parts of SNAP that signing and verifying share. */
final class Snap
{
    /**
     * The string to sign of a transaction: with an access token for HMAC,
     * without one for RSA. The path is the relative URL with its query.
     */
    public static function stringToSign(
        string $method,
        string $path,
        string $body,
        string $timestamp,
        #[\SensitiveParameter] ?string $accessToken = null,
    ): string {
        $small = self::minify($body) ?? throw new Refused(Reason::MalformedBody);

        return self::join($method, $path, $accessToken, $small, $timestamp);
    }

    /** The string to sign of an access token request. */
    public static function tokenStringToSign(string $clientId, string $timestamp): string
    {
        return "$clientId|$timestamp";
    }

    /**
     * The string to sign over these exact body bytes.
     *
     * @internal
     */
    public static function join(
        string $method,
        string $path,
        #[\SensitiveParameter] ?string $accessToken,
        string $body,
        string $timestamp,
    ): string {
        $token = $accessToken === null ? '' : "$accessToken:";

        return "$method:$path:$token" . hash('sha256', $body) . ":$timestamp";
    }

    /**
     * Removes JSON white space outside strings and changes nothing else. Null
     * if the body ends inside a string.
     */
    public static function minify(string $json): ?string
    {
        $out = '';
        $end = strlen($json);
        $at = 0;
        while ($at < $end) {
            $plain = strcspn($json, "\" \t\r\n", $at);
            $out .= substr($json, $at, $plain);
            $at += $plain;
            if ($at >= $end) {
                break;
            }
            if ($json[$at] !== '"') {
                $at++;
                continue;
            }
            // Find the quote that closes the string, stepping over escapes.
            $close = $at + 1;
            while (true) {
                if ($close >= $end) {
                    return null;
                }
                $close += strcspn($json, '"\\', $close);
                if ($close < $end && $json[$close] === '"') {
                    break;
                }
                $close += 2;
            }
            $out .= substr($json, $at, $close - $at + 1);
            $at = $close + 1;
        }

        return $out;
    }

    /** A time as SNAP writes it, in Jakarta. Now, if no time is given. */
    public static function timestamp(?int $unix = null): string
    {
        return gmdate('Y-m-d\TH:i:s', ($unix ?? time()) + 7 * 3600) . '+07:00';
    }

    /**
     * Seconds since 1970 for a SNAP timestamp, or null if it is not one.
     *
     * @internal
     */
    public static function unixSeconds(string $timestamp): ?int
    {
        $form = '/\A(\d{4})-(\d\d)-(\d\d)T([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.\d+)?'
            . '(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\z/';
        if (preg_match($form, $timestamp, $m) !== 1 || !checkdate((int) $m[2], (int) $m[3], (int) $m[1])) {
            return null;
        }
        // The fraction is ignored.
        $plain = preg_replace('/\.\d+/', '', $timestamp);

        return (new \DateTimeImmutable($plain))->getTimestamp();
    }

    /**
     * One header, whatever the case of its name. Takes `name => value` and
     * `name => [values]`. A header sent twice is refused.
     *
     * @param array<array-key, mixed> $headers
     */
    public static function header(#[\SensitiveParameter] array $headers, string $name): ?string
    {
        $found = [];
        foreach ($headers as $key => $value) {
            if (strcasecmp((string) $key, $name) === 0) {
                array_push($found, ...array_values((array) $value));
            }
        }
        if (count($found) > 1) {
            throw new Refused(Reason::RepeatedHeader);
        }
        $value = $found[0] ?? null;

        return is_string($value) ? $value : null;
    }

    /**
     * A header that must be there and not blank.
     *
     * @internal
     * @param array<array-key, mixed> $headers
     */
    public static function required(#[\SensitiveParameter] array $headers, string $name, Reason $missing): string
    {
        $value = self::header($headers, $name);
        if ($value === null || trim($value, " \t\r\n\f\v") === '') {
            throw new Refused($missing);
        }

        return $value;
    }

    /**
     * The X-SIGNATURE header. Base64 has no comma, so a comma means a server
     * joined two headers into one.
     *
     * @internal
     * @param array<array-key, mixed> $headers
     */
    public static function signature(#[\SensitiveParameter] array $headers): string
    {
        $signature = self::required($headers, 'X-SIGNATURE', Reason::MissingSignature);
        if (str_contains($signature, ',')) {
            throw new Refused(Reason::RepeatedHeader);
        }

        return $signature;
    }

    /**
     * The bytes of a base64 signature, written the one standard way.
     *
     * @internal
     */
    public static function decodeSignature(string $signature): string
    {
        $bytes = base64_decode($signature, true);
        if ($bytes === false || base64_encode($bytes) !== $signature) {
            throw new Refused(Reason::BadSignature);
        }

        return $bytes;
    }
}
