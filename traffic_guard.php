#!/usr/bin/env php
<?php
/**
 * Splynx Traffic Guard — Delta-Based Anomaly Detection
 *
 * Compares today's traffic counters against the previous snapshot to detect
 * impossible growth rates (NetFlow v9 accounting bugs).
 *
 * Notes on behavior:
 *   - Delta checks enforce a minimum $minWindowHours (default 0.5h). At a 15-min
 *     cron (0.25h), this gives burst headroom where the effective steady-state
 *     trigger rate is (minWindowHours / cronHours) * thresholdPerHourGB (2x at 0.5h).
 *   - Services appearing mid-day for the first time are checked against hours since
 *     midnight (lenient for newly active services).
 *   - Deletion cooldown ($deleteCooldownMinutes, default 120m) prevents repeated
 *     deletions if NetFlow re-spikes shortly after a delete; it is a per-window
 *     cooldown, not a once-per-day cap.
 *   - Unverified-service Slack suppression ($unverifiedAlertCooldownMinutes,
 *     default 120m) suppresses repeated Slack alerts for the entire window even
 *     if the unverified detail changes; detail transitions are still logged locally.
 *   - Running with --dry-run does NOT update snapshot.json; the next live run will
 *     measure elapsed time from the last live snapshot, and repeated --dry-run
 *     invocations will re-alert for unverified services.
 *
 * Usage:
 *   php traffic_guard.php              # Normal run (check + delete + alert)
 *   php traffic_guard.php --dry-run    # Report only, no deletions or snapshot changes
 *
 * Cron (www-data, every 15 minutes):
 *   5,20,35,50 * * * * /usr/bin/php /var/www/html/splynx-traffic-guard/traffic_guard.php >> /var/www/html/splynx-traffic-guard/traffic_guard.log 2>&1
 */

require_once __DIR__ . '/config.php';

// --- Strict CLI argument validation ---
foreach (array_slice($argv ?? [], 1) as $arg) {
    if ($arg === '--help' || $arg === '-h') {
        echo "Usage: php traffic_guard.php [--dry-run]\n";
        exit(0);
    }
    if ($arg !== '--dry-run') {
        fwrite(STDERR, "ERROR: Unknown argument '{$arg}'. Use --dry-run or --help.\n");
        exit(2);
    }
}

$options = getopt('', ['dry-run']);
if ($options === false) {
    fwrite(STDERR, "ERROR: Failed to parse CLI arguments.\n");
    exit(2);
}
$dryRun = isset($options['dry-run']);

// --- Configuration ---
$thresholdPerHourBytes = $thresholdPerHourGB * 1073741824;
$snapshotFile = __DIR__ . '/snapshot.json';

// Optional settings (can be overridden in config.php)
$minWindowHours = (float)($minWindowHours ?? 0.5);
$ignoreServiceIds = $ignoreServiceIds ?? [];
$ignoreTariffIds = $ignoreTariffIds ?? [];
$ignoreRouterIds = $ignoreRouterIds ?? [];
$ignoreDescriptionKeywords = $ignoreDescriptionKeywords ?? [];
$deleteCooldownSeconds = (int)($deleteCooldownMinutes ?? 120) * 60;
$unverifiedCooldownSeconds = (int)($unverifiedAlertCooldownMinutes ?? 120) * 60;

$today = (new DateTime())->format('Y-m-d');
$now = time();

if ($dryRun) {
    logMsg("=== DRY RUN MODE (snapshot will not be updated) ===");
}

logMsg("Traffic Guard starting. Date: {$today}");

// --- Load previous snapshot ---
$prevSnapshot = [];
$prevTimestamp = null;
$deletedRecently = [];
$unverifiedAlerted = [];

if (file_exists($snapshotFile)) {
    $raw = json_decode(file_get_contents($snapshotFile), true);
    if (is_array($raw)) {
        // Carry over active cooldowns / alert-suppression windows (even across midnight)
        if (!empty($raw['deleted_recently']) && is_array($raw['deleted_recently'])) {
            foreach ($raw['deleted_recently'] as $dSvcId => $dTs) {
                if (($now - (int)$dTs) < $deleteCooldownSeconds) {
                    $deletedRecently[(string)$dSvcId] = (int)$dTs;
                }
            }
        }
        if (!empty($raw['unverified_alerted']) && is_array($raw['unverified_alerted'])) {
            foreach ($raw['unverified_alerted'] as $uSvcId => $entry) {
                $uTs = is_array($entry) ? (int)($entry['ts'] ?? 0) : (int)$entry;
                $uDetail = is_array($entry) ? (string)($entry['detail'] ?? '') : '';
                if (($now - $uTs) < $unverifiedCooldownSeconds) {
                    $unverifiedAlerted[(string)$uSvcId] = [
                        'ts' => $uTs,
                        'detail' => $uDetail,
                    ];
                }
            }
        }

        if (isset($raw['timestamp'], $raw['date'], $raw['counters'])) {
            if ($raw['date'] === $today) {
                $prevSnapshot = $raw['counters'];
                $prevTimestamp = (int)$raw['timestamp'];
                $hoursAgo = round(($now - $prevTimestamp) / 3600, 2);
                logMsg("Loaded snapshot from {$hoursAgo}h ago (" . count($prevSnapshot) . " services)");
            } else {
                logMsg("New day detected (snapshot was from {$raw['date']}). First run of the day.");
                $prevTimestamp = null;
            }
        }
    }
}

// --- Fetch today's counters from Splynx ---
logMsg("Fetching today's traffic counters...");

$allCounters = [];
$offset = 0;
$pageSize = 500;

while (true) {
    $batch = apiGet('admin/customers/customer-traffic-counter', [
        'main_attributes' => [
            'date' => ['BETWEEN', $today, $today],
        ],
        'limit' => $pageSize,
        'offset' => $offset,
    ]);

    if (!is_array($batch) || empty($batch)) break;
    $allCounters = array_merge($allCounters, $batch);
    if (count($batch) < $pageSize) break;
    $offset += $pageSize;
}

logMsg("Fetched " . count($allCounters) . " counters for today");

if (empty($allCounters)) {
    logMsg("No counters for today yet. Exiting.");
    exit(0);
}

// --- Build current snapshot & service->customer lookup ---
$currentSnapshot = [];
$serviceCustomerMap = [];

foreach ($allCounters as $counter) {
    $svcId = $counter['service_id'] ?? null;
    if (!$svcId) continue;

    $svcKey = (string)$svcId;
    $currentSnapshot[$svcKey] = [
        'up' => (float)($counter['up'] ?? 0),
        'down' => (float)($counter['down'] ?? 0),
    ];

    if (!empty($counter['customer_id'])) {
        $serviceCustomerMap[$svcKey] = $counter['customer_id'];
    }
}

logMsg("Mapped " . count($serviceCustomerMap) . "/" . count($currentSnapshot) . " services to customer IDs");

// --- Detect anomalies ---
$anomalies = [];

if ($prevTimestamp !== null) {
    $actualHoursElapsed = max(($now - $prevTimestamp) / 3600, 0.01);
    $hoursElapsed = max($actualHoursElapsed, $minWindowHours);
    $allowedGrowth = $thresholdPerHourBytes * $hoursElapsed;

    logMsg(
        "Delta mode: " . round($actualHoursElapsed, 2) . "h actual"
        . ($actualHoursElapsed < $minWindowHours ? " (floored to " . round($hoursElapsed, 2) . "h)" : "")
        . ", allowed growth per service: " . round($allowedGrowth / 1073741824, 1) . " GB"
    );

    foreach ($currentSnapshot as $svcId => $current) {
        $currentTotal = $current['up'] + $current['down'];
        $custId = $serviceCustomerMap[$svcId] ?? null;

        if (isset($prevSnapshot[$svcId])) {
            $prevTotal = $prevSnapshot[$svcId]['up'] + $prevSnapshot[$svcId]['down'];
            $delta = $currentTotal - $prevTotal;

            if ($delta < 0) {
                $anomalies[] = buildAnomaly($svcId, $custId, $today, $current, $delta, 'negative_delta');
            } elseif ($delta > $allowedGrowth) {
                $anomalies[] = buildAnomaly($svcId, $custId, $today, $current, $delta, 'excessive_growth');
            }
        } else {
            // Mid-day newly appearing service: evaluate against hours since midnight
            $hoursSinceMidnight = max((float)date('G') + (float)date('i') / 60, $minWindowHours);
            $allowedFromMidnight = $thresholdPerHourBytes * $hoursSinceMidnight;

            if ($currentTotal > $allowedFromMidnight) {
                $anomalies[] = buildAnomaly($svcId, $custId, $today, $current, $currentTotal, 'new_service_excessive');
            }
        }
    }
} else {
    $hoursSinceMidnight = max((float)date('G') + (float)date('i') / 60, $minWindowHours);
    $allowedFromMidnight = $thresholdPerHourBytes * $hoursSinceMidnight;

    logMsg("First run mode: " . round($hoursSinceMidnight, 2) . "h since midnight, allowed total per service: " . round($allowedFromMidnight / 1073741824, 1) . " GB");

    foreach ($currentSnapshot as $svcId => $current) {
        $currentTotal = $current['up'] + $current['down'];
        if ($currentTotal > $allowedFromMidnight) {
            $custId = $serviceCustomerMap[$svcId] ?? null;
            $anomalies[] = buildAnomaly($svcId, $custId, $today, $current, $currentTotal, 'first_run_excessive');
        }
    }
}

// --- Evaluate exclusions (lazy API lookup only for triggered anomalies) ---
$detectedCount = count($anomalies);
$filteredAnomalies = [];

foreach ($anomalies as $a) {
    $svcId = $a['service_id'];
    $custId = $a['customer_id'];
    $prevUnverifiedDetail = $unverifiedAlerted[$svcId]['detail'] ?? null;

    $result = checkServiceExclusion($svcId, $custId, $prevUnverifiedDetail);
    if ($result['status'] === 'ignore') {
        if (isset($unverifiedAlerted[$svcId])) {
            $prevWas = $unverifiedAlerted[$svcId]['detail'] ?: 'unknown';
            logMsg("RECOVERED: Service #{$svcId} exclusion state resolved (was: {$prevWas}; now: {$result['detail']})");
            unset($unverifiedAlerted[$svcId]);
        }
        logMsg("IGNORED: Service #{$svcId} matched exclusion rule ({$result['detail']})");
        continue;
    }

    if ($result['status'] === 'unverified') {
        $a['unverified'] = true;
        $a['unverified_detail'] = $result['detail'];
    } else {
        if (isset($unverifiedAlerted[$svcId])) {
            $prevWas = $unverifiedAlerted[$svcId]['detail'] ?: 'unknown';
            logMsg("RECOVERED: Service #{$svcId} exclusions verifiable again (was: {$prevWas})");
            unset($unverifiedAlerted[$svcId]);
        }
    }

    $filteredAnomalies[] = $a;
}
$anomalies = $filteredAnomalies;

// --- Process anomalies ---
$deletedCount = 0;
$wouldDeleteCount = 0;
$alertOnlyCount = 0;
$suppressedCount = 0;
$errorCount = 0;
$slackAnomalies = [];

if (!empty($anomalies)) {
    logMsg("Found " . count($anomalies) . " anomalous counter(s)");

    foreach ($anomalies as $idx => $a) {
        $svc = $a['service_id'];
        $dt = $a['date'];
        $metricWord = in_array($a['reason'], ['new_service_excessive', 'first_run_excessive'], true) ? 'total' : 'delta';

        logMsg("ANOMALY: Service #{$svc} — {$dt} — " . round($a['delta'] / 1073741824, 2) . " GB {$metricWord} ({$a['reason']})");

        if (!empty($a['unverified'])) {
            $anomalies[$idx]['alert_only'] = true;
            $anomalies[$idx]['status_note'] = 'not deleted (unverified exclusions)';

            // Roll back snapshot: preserve prev if known, or 0 so first-seen services stay on tight delta check
            $currentSnapshot[$svc] = $prevSnapshot[$svc] ?? ['up' => 0, 'down' => 0];

            if (isset($unverifiedAlerted[$svc])) {
                $minsAgo = round(($now - $unverifiedAlerted[$svc]['ts']) / 60);
                $unverifiedAlerted[$svc]['detail'] = $a['unverified_detail'];
                $suppressedCount++;
                logMsg("  → ALERT SUPPRESSED (unverified: {$a['unverified_detail']}; suppression window started {$minsAgo}m ago; snapshot rolled back)");
            } else {
                $unverifiedAlerted[$svc] = [
                    'ts' => $now,
                    'detail' => $a['unverified_detail'],
                ];
                $alertOnlyCount++;
                $slackAnomalies[] = $anomalies[$idx];
                logMsg("  → ALERT ONLY (fail-safe: {$a['unverified_detail']}; snapshot rolled back)");
            }
            continue;
        }

        if ($a['reason'] === 'negative_delta') {
            $anomalies[$idx]['alert_only'] = true;
            $anomalies[$idx]['status_note'] = 'not deleted (negative delta)';
            $alertOnlyCount++;
            $slackAnomalies[] = $anomalies[$idx];
            logMsg("  → ALERT ONLY (skipping delete on negative_delta)");
            continue;
        }

        if (isset($deletedRecently[$svc])) {
            $minsAgo = round(($now - $deletedRecently[$svc]) / 60);
            $anomalies[$idx]['alert_only'] = true;
            $anomalies[$idx]['status_note'] = "not deleted (cooldown, {$minsAgo}m ago)";
            $alertOnlyCount++;
            $slackAnomalies[] = $anomalies[$idx];
            logMsg("  → ALERT ONLY (deleted {$minsAgo}m ago; within cooldown)");
            continue;
        }

        if (!$dryRun) {
            $deleted = apiDelete("admin/customers/customer-traffic-counter/{$svc}--{$dt}");
            if ($deleted) {
                $anomalies[$idx]['deleted'] = true;
                $deletedCount++;
                // Match Splynx's post-delete state (0) and record cooldown
                $currentSnapshot[$svc] = ['up' => 0, 'down' => 0];
                $deletedRecently[$svc] = $now;
                logMsg("  → DELETED (snapshot reset to 0)");
            } else {
                $errorCount++;
                logMsg("  → FAILED to delete");
            }
        } else {
            $wouldDeleteCount++;
            logMsg("  → DRY RUN: Would delete");
        }

        $slackAnomalies[] = $anomalies[$idx];
    }
}

// --- Save snapshot (after deletions/rollbacks) ---
if (!$dryRun) {
    $snapshotData = [
        'timestamp' => $now,
        'date' => $today,
        'counters' => $currentSnapshot,
        'deleted_recently' => $deletedRecently,
        'unverified_alerted' => $unverifiedAlerted,
    ];
    file_put_contents($snapshotFile, json_encode($snapshotData));
    logMsg("Snapshot saved (" . count($currentSnapshot) . " services)");
}

if (empty($anomalies)) {
    if ($detectedCount > 0) {
        logMsg("All {$detectedCount} detected anomaly(ies) matched exclusion rules." . ($dryRun ? '' : ' Snapshot updated.'));
    } else {
        logMsg("No anomalies detected. All clear.");
    }
    exit(0);
}

// --- Send Slack alert ---
$deleteSummary = $dryRun
    ? "{$wouldDeleteCount} would-delete"
    : "{$deletedCount} deleted";
logMsg(
    "Summary: " . count($anomalies) . " anomalies, {$deleteSummary}, "
    . "{$alertOnlyCount} alert-only, {$suppressedCount} suppressed, {$errorCount} failed"
);

if (!empty($slackAnomalies)) {
    $primaryDeleteCount = $dryRun ? $wouldDeleteCount : $deletedCount;
    sendSlackAlert($slackAnomalies, $dryRun, $primaryDeleteCount, $alertOnlyCount, $suppressedCount, $errorCount);
} else {
    logMsg("All anomalies were suppressed unverified duplicates; no Slack alert sent.");
}

logMsg("Done.");
exit($errorCount > 0 ? 1 : 0);


// ============================================================
// Functions
// ============================================================

function buildAnomaly(string $svcId, $custId, string $date, array $current, float $delta, string $reason): array
{
    return [
        'service_id' => $svcId,
        'customer_id' => $custId,
        'date' => $date,
        'up' => $current['up'],
        'down' => $current['down'],
        'total' => $current['up'] + $current['down'],
        'delta' => $delta,
        'reason' => $reason,
        'deleted' => false,
        'alert_only' => false,
        'unverified' => false,
        'unverified_detail' => '',
        'status_note' => '',
    ];
}

/**
 * Determine whether a service is excluded from anomaly deletion.
 * Returns ['status' => 'ignore'|'allow'|'unverified', 'detail' => string].
 */
function checkServiceExclusion(string $svcId, $custId, ?string $prevUnverifiedDetail = null): array
{
    global $ignoreServiceIds, $ignoreTariffIds, $ignoreRouterIds, $ignoreDescriptionKeywords;
    static $customerServicesCache = [];

    if (!empty($ignoreServiceIds) && in_array((int)$svcId, array_map('intval', $ignoreServiceIds), true)) {
        return ['status' => 'ignore', 'detail' => "service_id={$svcId}"];
    }

    $needsServiceLookup = !empty($ignoreTariffIds) || !empty($ignoreRouterIds) || !empty($ignoreDescriptionKeywords);
    if (!$needsServiceLookup) {
        return ['status' => 'allow', 'detail' => 'no_rules'];
    }

    if (empty($custId)) {
        logUnverifiedWarning(
            "WARNING: No customer_id on traffic counter for Service #{$svcId} — cannot evaluate tariff/router/description exclusions",
            'missing customer_id',
            $prevUnverifiedDetail
        );
        return ['status' => 'unverified', 'detail' => 'missing customer_id'];
    }

    $custKey = (string)$custId;
    if (!array_key_exists($custKey, $customerServicesCache)) {
        $services = apiGet("admin/customers/customer/{$custKey}/internet-services");
        $customerServicesCache[$custKey] = is_array($services) ? $services : false;
    }

    if ($customerServicesCache[$custKey] === false) {
        logUnverifiedWarning(
            "WARNING: Failed to fetch internet services for Customer #{$custKey} (Service #{$svcId})",
            'API lookup failed',
            $prevUnverifiedDetail
        );
        return ['status' => 'unverified', 'detail' => 'API lookup failed'];
    }

    foreach ($customerServicesCache[$custKey] as $svc) {
        if ((string)($svc['id'] ?? '') !== $svcId) continue;

        $tariffId = (int)($svc['tariff_id'] ?? 0);
        if (!empty($ignoreTariffIds) && in_array($tariffId, array_map('intval', $ignoreTariffIds), true)) {
            return ['status' => 'ignore', 'detail' => "tariff_id={$tariffId}"];
        }

        $routerId = (int)($svc['router_id'] ?? 0);
        if (!empty($ignoreRouterIds) && in_array($routerId, array_map('intval', $ignoreRouterIds), true)) {
            return ['status' => 'ignore', 'detail' => "router_id={$routerId}"];
        }

        if (!empty($ignoreDescriptionKeywords)) {
            $desc = strtolower($svc['description'] ?? '');
            foreach ($ignoreDescriptionKeywords as $kw) {
                if ($kw !== '' && strpos($desc, strtolower($kw)) !== false) {
                    return ['status' => 'ignore', 'detail' => "description~={$kw}"];
                }
            }
        }

        return ['status' => 'allow', 'detail' => 'verified'];
    }

    logUnverifiedWarning(
        "WARNING: Service #{$svcId} not found in Customer #{$custKey} internet-services list",
        'service not found',
        $prevUnverifiedDetail
    );
    return ['status' => 'unverified', 'detail' => 'service not found'];
}

/**
 * Log an unverified warning unless it repeats the exact same detail while suppressed.
 */
function logUnverifiedWarning(string $message, string $detail, ?string $prevDetail): void
{
    if ($prevDetail === null || $prevDetail === '') {
        logMsg($message);
    } elseif ($prevDetail !== $detail) {
        logMsg("{$message} (detail changed: {$prevDetail} -> {$detail})");
    }
}

/**
 * Make a GET request to the Splynx API.
 */
function apiGet(string $endpoint, array $params = [])
{
    global $splynxBaseUrl, $apiKey, $apiSecret;

    $url = rtrim($splynxBaseUrl, '/') . '/' . ltrim($endpoint, '/');
    $qs = http_build_query($params);
    if ($qs) $url .= '?' . $qs;

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => [
            'Authorization: Basic ' . base64_encode($apiKey . ':' . $apiSecret),
            'Accept: application/json',
        ],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_TIMEOUT => 60,
        CURLOPT_CONNECTTIMEOUT => 10,
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false) {
        logMsg("  API ERROR: cURL error: {$curlError}");
        return null;
    }

    if ($httpCode < 200 || $httpCode >= 300) {
        if ($httpCode === 404) return [];
        logMsg("  API ERROR: HTTP {$httpCode} — " . substr($response, 0, 200));
        return null;
    }

    return json_decode($response, true);
}

/**
 * Make a DELETE request to the Splynx API.
 * Uses {service_id}--{date} composite key format.
 */
function apiDelete(string $endpoint): bool
{
    global $splynxBaseUrl, $apiKey, $apiSecret;

    $url = rtrim($splynxBaseUrl, '/') . '/' . ltrim($endpoint, '/');

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST => 'DELETE',
        CURLOPT_HTTPHEADER => [
            'Authorization: Basic ' . base64_encode($apiKey . ':' . $apiSecret),
            'Accept: application/json',
        ],
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_CONNECTTIMEOUT => 10,
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false) {
        logMsg("  DELETE cURL error: {$curlError}");
        return false;
    }

    return ($httpCode >= 200 && $httpCode < 300);
}

/**
 * Send a Slack notification about detected anomalies.
 */
function sendSlackAlert(array $anomalies, bool $dryRun, int $primaryDeleteCount, int $alertOnlyCount, int $suppressedCount, int $errorCount): void
{
    global $slackWebhookUrl, $splynxAdminUrl;

    if (empty($slackWebhookUrl)) {
        logMsg("WARNING: No Slack webhook configured");
        return;
    }

    $prefix = $dryRun ? ':eyes: *Traffic Guard (DRY RUN)*' : ':rotating_light: *Traffic Guard Alert*';
    $summary = count($anomalies) . " anomalous traffic counter(s) reported";

    $parts = [
        $dryRun ? "{$primaryDeleteCount} would delete" : "{$primaryDeleteCount} deleted",
    ];
    if ($alertOnlyCount > 0) $parts[] = "{$alertOnlyCount} alert-only";
    if (!$dryRun && $errorCount > 0) $parts[] = "{$errorCount} failed";
    $summary .= ' — ' . implode(', ', $parts);

    $lines = ["{$prefix}\n{$summary}\n"];

    foreach ($anomalies as $a) {
        $deltaGB = round($a['delta'] / 1073741824, 2);

        if (!empty($a['alert_only'])) {
            $note = $a['status_note'] ?: 'not deleted';
            $status = "⚠️ {$note}";
        } elseif ($dryRun) {
            $status = 'would delete';
        } else {
            $status = $a['deleted'] ? '✅ deleted' : '❌ failed';
        }

        $svcLabel = "Service #{$a['service_id']}";
        if (!empty($splynxAdminUrl) && !empty($a['customer_id'])) {
            $url = rtrim($splynxAdminUrl, '/') . "/admin/customers/view/{$a['customer_id']}?tab=internet";
            $svcLabel = "<{$url}|{$svcLabel}>";
        }

        $metricWord = in_array($a['reason'], ['new_service_excessive', 'first_run_excessive'], true) ? 'total' : 'delta';
        $lines[] = "• {$svcLabel} — {$a['date']} — *{$deltaGB} GB* {$metricWord} ({$a['reason']}) [{$status}]";
    }

    $text = implode("\n", $lines);

    $contextParts = [
        'Threshold: ' . $GLOBALS['thresholdPerHourGB'] . ' GB/hour (min window: ' . $GLOBALS['minWindowHours'] . 'h)',
    ];
    if ($suppressedCount > 0) {
        $contextParts[] = "{$suppressedCount} suppressed (repeated unverified)";
    }
    $contextParts[] = date('Y-m-d H:i:s');

    $payload = [
        'text' => strip_tags("Traffic Guard: {$summary}"),
        'blocks' => [
            ['type' => 'section', 'text' => ['type' => 'mrkdwn', 'text' => $text]],
            ['type' => 'context', 'elements' => [
                ['type' => 'mrkdwn', 'text' => '_' . implode(' — ', $contextParts) . '_']
            ]],
        ],
    ];

    $ch = curl_init($slackWebhookUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($payload),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_TIMEOUT => 10,
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($httpCode === 200) {
        logMsg("Slack notification sent");
    } else {
        logMsg("WARNING: Slack notification failed (HTTP {$httpCode})");
    }
}

/**
 * Log a timestamped message.
 */
function logMsg(string $msg): void
{
    global $logFile;
    $line = '[' . date('Y-m-d H:i:s') . '] ' . $msg . "\n";
    echo $line;
    if (!empty($logFile)) {
        file_put_contents($logFile, $line, FILE_APPEND);
    }
}