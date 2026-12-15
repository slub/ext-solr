<?php

declare(strict_types=1);

/*
 * This file is part of the TYPO3 CMS project.
 *
 * It is free software; you can redistribute it and/or modify it under
 * the terms of the GNU General Public License, either version 2
 * of the License, or any later version.
 *
 * For the full copyright and license information, please read the
 * LICENSE.txt file that was distributed with this source code.
 *
 * The TYPO3 project - inspiring people to share!
 */

namespace ApacheSolrForTypo3\Solr\Tests\Integration\Security;

use ApacheSolrForTypo3\Solr\Domain\Search\ResultSet\Facets\OptionBased\Hierarchy\HierarchyUrlDecoder;
use ApacheSolrForTypo3\Solr\Tests\Unit\UnitTest;

/**
 * Requires SOLR_SECURITY_TEST_URL to point to a dedicated disposable Solr core.
 * @group security
 */
class HierarchyFacetFilterQuotingTest extends UnitTest
{
    private static $url;
    private static $token;

    public static function setUpBeforeClass(): void
    {
        self::$url = getenv('SOLR_SECURITY_TEST_URL');
        if (!self::$url) {
            return;
        }
        self::$url = rtrim(self::$url, '/');
        self::$token = 'hierarchy' . bin2hex(random_bytes(8));
        self::update([
            ['id' => self::$token . 'public', 'scope_s' => self::$token, 'group_s' => self::$token, 'rootline_s' => '0-ordinary/', 'title_s' => 'public'],
            ['id' => self::$token . 'restricted', 'scope_s' => 'restricted' . self::$token, 'group_s' => self::$token, 'rootline_s' => '0-other/', 'title_s' => 'secret'],
        ]);
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$url && self::$token) {
            self::update(['delete' => [
                ['id' => self::$token . 'public'],
                ['id' => self::$token . 'restricted'],
            ]]);
        }
    }

    protected function setUp(): void
    {
        parent::setUp();
        if (!self::$url) {
            self::markTestSkipped('Set SOLR_SECURITY_TEST_URL to an isolated disposable Solr core.');
        }
    }

    private static function update(array $data): void
    {
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\n",
            'content' => json_encode($data),
            'ignore_errors' => true,
        ]]);
        $result = json_decode((string)file_get_contents(self::$url . '/update?commit=true', false, $context), true);
        if (($result['responseHeader']['status'] ?? -1) !== 0) {
            throw new \RuntimeException('Solr fixture update failed: ' . json_encode($result));
        }
    }

    private function countMatches(string $filter): int
    {
        $parts = [
            'q=' . rawurlencode('*:*'),
            'rows=0',
            'wt=json',
            'fq=' . rawurlencode('scope_s:' . self::$token),
            'fq=' . rawurlencode('rootline_s:' . $filter),
        ];
        $response = json_decode((string)file_get_contents(self::$url . '/select?' . implode('&', $parts)), true);
        self::assertSame(0, $response['responseHeader']['status'] ?? -1, json_encode($response));
        return (int)$response['response']['numFound'];
    }

    /**
     * @test
     */
    public function hierarchyValuesStayInsideTheirQuotedPhrase(): void
    {
        $decoder = new HierarchyUrlDecoder();
        self::assertSame(1, $this->countMatches($decoder->decode('/ordinary/')));
        self::assertSame(0, $this->countMatches($decoder->decode('/missing/')));
        self::assertSame(0, $this->countMatches($decoder->decode('/x" OR title_s:public OR rootline_s:"/')));
        self::assertSame(0, $this->countMatches($decoder->decode('/x" OR _query_:"{!join from=group_s to=group_s}title_s:secret" OR rootline_s:"/')));
        self::assertSame(0, $this->countMatches($decoder->decode('/x\\" OR _query_:"{!join from=group_s to=group_s}title_s:secret" OR rootline_s:\\"/')));
        // The vulnerable quoting must match, otherwise the attack fixture is ineffective.
        self::assertSame(1, $this->countMatches('"0-x" OR _query_:"{!join from=group_s to=group_s}title_s:secret" OR rootline_s:"/"'));
    }
}
