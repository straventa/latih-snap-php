<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/**
 * Why a request is refused. The first group comes from the verifiers. The
 * second is for your own checks after a callback was verified.
 */
enum Reason
{
    case MissingSignature;
    case MissingTimestamp;
    case MissingToken;
    case WrongClientId;
    case MalformedTimestamp;
    case StaleTimestamp;
    case MalformedBody;
    case RepeatedHeader;
    case BadSignature;

    /** HMAC only: your app never gave out this access token, or it has ended. */
    case InvalidToken;
    case BadRequest;
    case TransactionNotFound;
    case InvalidAmount;
    case InternalError;

    /** The HTTP status that refuses the request. */
    public function status(): int
    {
        return match ($this) {
            self::MissingSignature, self::MissingTimestamp, self::MalformedTimestamp,
            self::MalformedBody, self::RepeatedHeader, self::BadRequest => 400,
            self::MissingToken, self::WrongClientId, self::StaleTimestamp,
            self::BadSignature, self::InvalidToken => 401,
            self::TransactionNotFound, self::InvalidAmount => 404,
            self::InternalError => 500,
        };
    }

    /** The last two digits of the SNAP response code. */
    public function caseCode(): string
    {
        return match ($this) {
            self::MissingSignature, self::MissingTimestamp => '02',
            self::MalformedTimestamp, self::RepeatedHeader, self::MissingToken,
            self::InvalidToken, self::TransactionNotFound => '01',
            self::InvalidAmount => '13',
            default => '00',
        };
    }

    public function message(): string
    {
        return match ($this) {
            self::MissingSignature => 'the signature is missing or empty',
            self::MissingTimestamp => 'the timestamp is missing or empty',
            self::MissingToken => 'the bearer access token is missing',
            self::WrongClientId => 'the client ID is not the expected one',
            self::MalformedTimestamp => 'the timestamp is not ISO 8601 with an offset',
            self::StaleTimestamp => 'the timestamp is more than 5 minutes from now',
            self::MalformedBody => 'the body ends inside a JSON string',
            self::RepeatedHeader => 'a signed header is sent more than once',
            self::BadSignature => 'the signature does not match',
            self::InvalidToken => 'the access token is not valid',
            self::BadRequest => 'bad request',
            self::TransactionNotFound => 'transaction not found',
            self::InvalidAmount => 'invalid amount',
            self::InternalError => 'internal server error',
        };
    }
}
