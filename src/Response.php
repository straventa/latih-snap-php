<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/**
 * The answer to a request. The service code is the two digits of the call you
 * answer: 52 for a QRIS notification, 25 for a virtual account payment, 24 for
 * a bill inquiry, 56 for a direct debit notification, 73 for a token request.
 */
final class Response
{
    /** @param array<string, string> $headers */
    private function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    /**
     * Success.
     *
     * @param array<string, mixed> $fields what else the call wants in the body
     */
    public static function ack(string $serviceCode, array $fields = []): self
    {
        return self::make(200, $serviceCode, '00', 'Successful', $fields);
    }

    public static function reject(string $serviceCode, Reason $reason): self
    {
        $case = $reason->caseCode();
        $message = $reason->message();
        // Virtual account services name the bill instead.
        if ($reason === Reason::TransactionNotFound && ($serviceCode === '24' || $serviceCode === '25')) {
            [$case, $message] = ['12', 'invalid bill or virtual account'];
        }

        return self::make($reason->status(), $serviceCode, $case, $message, []);
    }

    /** Sends the answer in plain PHP. */
    public function send(): void
    {
        http_response_code($this->status);
        foreach ($this->headers as $name => $value) {
            header("$name: $value");
        }
        echo $this->body;
    }

    /** @param array<string, mixed> $fields */
    private static function make(int $status, string $service, string $case, string $message, array $fields): self
    {
        if (preg_match('/\A\d\d\z/', $service) !== 1) {
            throw new \InvalidArgumentException('the service code is two digits');
        }
        $body = ['responseCode' => "$status$service$case", 'responseMessage' => $message] + $fields;

        return new self(
            $status,
            ['Content-Type' => 'application/json', 'X-TIMESTAMP' => Snap::timestamp()],
            json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        );
    }
}
