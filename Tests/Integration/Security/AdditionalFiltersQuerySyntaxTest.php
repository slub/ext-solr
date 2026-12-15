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

use ApacheSolrForTypo3\Solr\Domain\Search\Query\QueryBuilder;
use ApacheSolrForTypo3\Solr\Domain\Site\SiteHashService;
use ApacheSolrForTypo3\Solr\System\Configuration\TypoScriptConfiguration;
use ApacheSolrForTypo3\Solr\System\Logging\SolrLogManager;
use ApacheSolrForTypo3\Solr\Tests\Unit\UnitTest;

/**
 * Requires SOLR_SECURITY_TEST_URL to point to a dedicated disposable Solr core.
 * The outer scope filter models the access/site boundary, not the access plugin.
 * @group security
 */
class AdditionalFiltersQuerySyntaxTest extends UnitTest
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
        self::$token = 'security' . bin2hex(random_bytes(8));
        self::update([
            ['id' => self::$token . 'public', 'scope_s' => self::$token, 'group_s' => self::$token, 'title_s' => 'public', 'content' => 'searchable alpha beta'],
            ['id' => self::$token . 'restricted', 'scope_s' => 'restricted' . self::$token, 'group_s' => self::$token, 'title_s' => 'secret', 'content' => 'restricted secret'],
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

    private function builder(bool $suggest = false): QueryBuilder
    {
        $configuration = $this->getDumbMock(TypoScriptConfiguration::class);
        if ($suggest) {
            $configuration->method('getObjectByPathOrDefault')->willReturn([
                'suggestField' => 'title_s',
                'numberOfSuggestions' => 10,
            ]);
        }
        $builder = $this->getMockBuilder(QueryBuilder::class)
            ->setConstructorArgs([$configuration, $this->getDumbMock(SolrLogManager::class), $this->getDumbMock(SiteHashService::class)])
            ->onlyMethods(['useSiteHashFromTypoScript'])
            ->getMock();
        $builder->method('useSiteHashFromTypoScript')->willReturnSelf();
        return $builder;
    }

    private function countMatches(string $filter, bool $suggest = false): int
    {
        $builder = $this->builder($suggest);
        $query = $suggest
            ? $builder->buildSuggestQuery('pub', ['test' => $filter], 1, '')
            : $builder->buildSearchQuery('', 10, ['test' => $filter]);
        $params = $query->getParams();
        $parts = [
            'q=' . rawurlencode('*:*'),
            'rows=0',
            'wt=json',
            'fq=' . rawurlencode('scope_s:' . self::$token),
            'fq=' . rawurlencode($query->getFilterQuery('test')->getQuery()),
            'q.op=AND',
            'qf=title_s',
            'qs=9',
        ];
        if (isset($params['af0'])) {
            $parts[] = 'af0=' . rawurlencode($params['af0']);
        }
        if ($suggest) {
            $parts[] = 'facet=true';
            $parts[] = 'facet.field=title_s';
            $parts[] = 'facet.prefix=pub';
        }
        $response = json_decode((string)file_get_contents(self::$url . '/select?' . implode('&', $parts)), true);
        self::assertSame(0, $response['responseHeader']['status'] ?? -1, json_encode($response));
        return $suggest
            ? (int)($response['facet_counts']['facet_fields']['title_s'][1] ?? 0)
            : (int)$response['response']['numFound'];
    }

    public function filterProvider(): array
    {
        return [
            ['title_s:public', 1], ['title_s:missing', 0],
            ['title_s:pub*', 1], ['title_s:"public"', 1],
            ['title_s:public OR title_s:missing', 1],
            ['title_s:public title_s:missing', 1],
            ['title_s:public AND title_s:missing', 0],
            ['title_s:[a TO z]', 1],
            ['searchable', 1], ['public', 0],
            ['content:"alpha beta"', 1], ['content:"beta alpha"', 0],
            ['-title_s:missing', 1], ['-title_s:public', 0],
            ['(*:* -title_s:missing)', 1], ['(*:* -title_s:public)', 0],
            ['*:*', 1], ['', 1], [' ', 1],
        ];
    }

    /**
     * @test
     * @dataProvider filterProvider
     */
    public function ordinaryFiltersStillNarrowSearchAndSuggest(string $filter, int $expected): void
    {
        self::assertSame($expected, $this->countMatches($filter));
        self::assertSame($expected, $this->countMatches($filter, true));
    }

    public function maliciousFilterProvider(): array
    {
        return [
            ['{!join from=group_s to=group_s}title_s:%s'],
            ['_query_:"{!join from=group_s to=group_s}title_s:%s"'],
            ['title_s:public AND _query_:"{!join from=group_s to=group_s}title_s:%s"'],
            ['_qu\\ery_:"{!join from=group_s to=group_s}title_s:%s"'],
            ['_val_:"query({!join from=group_s to=group_s}title_s:%s)"'],
        ];
    }

    /**
     * @test
     * @dataProvider maliciousFilterProvider
     */
    public function nestedLocalAndFunctionQueriesCannotProbeRestrictedDocuments(string $filter): void
    {
        foreach ([false, true] as $suggest) {
            self::assertSame(
                $this->countMatches(sprintf($filter, 'missing'), $suggest),
                $this->countMatches(sprintf($filter, 'secret'), $suggest)
            );
        }
    }

    /**
     * @test
     */
    public function unprotectedJoinWouldRevealTheRestrictedFixture(): void
    {
        $parts = [
            'q=' . rawurlencode('*:*'),
            'rows=0',
            'wt=json',
            'fq=' . rawurlencode('scope_s:' . self::$token),
            'fq=' . rawurlencode('{!join from=group_s to=group_s}title_s:secret'),
        ];
        $response = json_decode((string)file_get_contents(self::$url . '/select?' . implode('&', $parts)), true);
        self::assertSame(1, $response['response']['numFound']);
    }
}
