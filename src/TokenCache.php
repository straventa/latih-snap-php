<?php

declare(strict_types=1);

namespace Straventa\LatihSnap;

/**
 * Keeps one access token for every PHP process that names the same file and
 * identity. It is replaced 60 seconds before it ends, or half way through a
 * life shorter than two minutes. A lock lets one caller make the request. While
 * the old token lasts, the others take it and do not wait; after that they wait
 * and share the result. If an early renewal fails, the old token is given while
 * it lasts, and the next try is 5 seconds later.
 *
 * Give each client and environment its own file.
 * The file holds the token: give it a folder that only your app can read.
 */
final class TokenCache
{
    private const EARLY_SECONDS = 60;
    private const RETRY_SECONDS = 5;

    private readonly string $id;

    /**
     * @param \Closure(): array<array-key, mixed> $fetch asks for a token and
     *     gives the decoded answer, with accessToken and expiresIn
     * @param string $identity whose token this is, such as the client key and
     *     the base URL. A token stored for another identity is not used.
     */
    public function __construct(
        private readonly \Closure $fetch,
        private readonly string $file,
        string $identity,
    ) {
        if (trim($identity) === '') {
            throw new \InvalidArgumentException('the identity is blank');
        }
        $this->id = hash('sha256', $identity);
    }

    public function get(): string
    {
        $fresh = $this->fresh();
        if ($fresh !== null) {
            return $fresh;
        }
        $stored = $this->stored();
        $lasts = $stored !== null && time() < $stored['expiresAt'];

        // Null: another caller is renewing it, and the old token still works.
        return $this->locked(function (): string {
            // Another caller may have fetched one while we waited.
            return $this->fresh() ?? $this->renew();
        }, wait: !$lasts) ?? $stored['token'];
    }

    /** Drops a token the provider no longer accepts, unless it was replaced already. */
    public function forget(#[\SensitiveParameter] string $token): void
    {
        $this->locked(function () use ($token): void {
            if (($this->stored()['token'] ?? null) === $token) {
                unlink($this->file);
            }
        });
    }

    private function fresh(): ?string
    {
        $stored = $this->stored();

        return $stored !== null && time() < min($stored['refreshAt'], $stored['expiresAt']) ? $stored['token'] : null;
    }

    private function renew(): string
    {
        try {
            return $this->refresh();
        } catch (\Throwable $e) {
            $stored = $this->stored();
            if ($stored === null || time() >= $stored['expiresAt']) {
                throw $e;
            }
            $retryAt = min(time() + self::RETRY_SECONDS, $stored['expiresAt']);
            try {
                $this->store(['refreshAt' => $retryAt] + $stored);
            } catch (\RuntimeException) {
                // The old token is still good. The next call tries again.
            }

            return $stored['token'];
        }
    }

    /** @return ?array{id: string, token: string, refreshAt: int, expiresAt: int} */
    private function stored(): ?array
    {
        clearstatcache(true, $this->file);
        $stored = is_file($this->file) ? json_decode((string) @file_get_contents($this->file), true) : null;

        return ($stored['id'] ?? null) === $this->id
            && is_string($stored['token'] ?? null)
            && is_int($stored['refreshAt'] ?? null)
            && is_int($stored['expiresAt'] ?? null) ? $stored : null;
    }

    private function refresh(): string
    {
        $sent = time();
        $answer = ($this->fetch)();
        $token = $answer['accessToken'] ?? null;
        $life = filter_var($answer['expiresIn'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if (!is_string($token) || trim($token) === '' || $life === false) {
            throw new \UnexpectedValueException('the token answer has no accessToken or expiresIn');
        }
        $refreshAt = $sent + $life - min(self::EARLY_SECONDS, intdiv($life, 2));

        $this->store(['id' => $this->id, 'token' => $token, 'refreshAt' => $refreshAt, 'expiresAt' => $sent + $life]);

        return $token;
    }

    /**
     * Written beside the file and renamed, so no reader sees half of it.
     * tempnam makes a file that only its owner can read.
     *
     * @param array<string, mixed> $data
     */
    private function store(#[\SensitiveParameter] array $data): void
    {
        $json = json_encode($data, JSON_THROW_ON_ERROR);
        $folder = dirname($this->file);
        // If the folder cannot be written, tempnam uses the system one instead.
        $part = @tempnam($folder, 'token');
        if (
            $part === false
            || realpath(dirname($part)) !== realpath($folder)
            || @file_put_contents($part, $json) !== strlen($json)
            || !@rename($part, $this->file)
        ) {
            if ($part !== false) {
                @unlink($part);
            }
            throw new \RuntimeException('cannot write the token file');
        }
    }

    /**
     * Null only when asked not to wait and another caller holds the lock.
     *
     * @template T
     * @param \Closure(): T $work
     * @return T|null
     */
    private function locked(\Closure $work, bool $wait = true): mixed
    {
        $lock = fopen($this->file . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('cannot lock the token file');
        }
        try {
            if (!flock($lock, $wait ? LOCK_EX : LOCK_EX | LOCK_NB, $busy)) {
                if (!$wait && $busy) {
                    return null;
                }
                throw new \RuntimeException('cannot lock the token file');
            }

            return $work();
        } finally {
            fclose($lock);
        }
    }
}
