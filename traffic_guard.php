#!/usr/bin/env php
<?php
/**
 * Splynx Traffic Guard — Hourly Delta-Based Anomaly Detection
 *
 * Runs every hour. Compares today's traffic counters against the previous
 * snapshot to detect impossible growth rates (NetFlow v9 accounting bugs).
 *
 * Logic:
 *   - Fetch today's traffic counters from Splynx
 *   - Load previous snapshot (service_id => bytes, with timestamp)
 *   - For each service: delta = current - previous
 *   - Allowed growth = $thresholdPerHourBytes × hours since last check
 *   - If delta > allowed growth → anomaly → delete + alert
 *   - Negative delta → anomaly (counter reset/corruption)
 *   - Save current snapshot for next run
 *
 * Usage:
 *   php traffic_guard.php              # Normal run (check + delete + alert)
 *   php traffic_guard.php --dry-run    # Report only, no deletions
 *
 * Cron (www-data, every hour):
 *   15 * * * * /usr/bin/php /var/www/html/splynx-traffic-guard/traffic_guard.php >> /var/www/html/splynx-traffic-guard/traffic_guard.log 2>&1
 */

require_once __DIR__ . '/config.php';

// --- Configuration ---
// Threshold per hour in bytes (from config)
$thresholdPerHourBytes = $thresholdPerHourGB * 1073741824;

// Snapshot file — stores previous counter values + timestamp
$snapshotFile = __DIR__ . '/snapshot.json';

// --- Parse CLI arguments ---
$options = getopt('', ['dry-run']);
$dryRun = isset($options['dry-run']);

$today = (new DateTime())->format('Y-m-d');
$now = time();

if ($dryRun) {
    logMsg("=== DRY RUN MODE ===");
}

logMsg("Traffic Guard starting. Date: {$today}");

// --- Load previous snapshot ---
$prevSnapshot = [];
$prevTimestamp = null;

if (file_exists($snapshotFile)) {
    $raw = json_decode(file_get_contents($snapshotFile), true);
    if ($raw && isset($raw['timestamp']) && isset($raw['date']) && isset($raw['counters'])) {
        if ($raw['date'] === $today) {
            // Same day — use previous values for delta calculation
            $prevSnapshot = $raw['counters'];  // service_id => ['up' => x, 'down' => y]
            $prevTimestamp = (int)$raw['timestamp'];
            $hoursAgo = round(($now - $prevTimestamp) / 3600, 1);
            logMsg("Loaded snapshot from {$hoursAgo}h ago (" . count($prevSnapshot) . " services)");
        } else {
            // New day — previous snapshot is from yesterday, can't do delta
            logMsg("New day detected (snapshot was from {$raw['date']}). First run of the day.");
            $prevTimestamp = null;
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

// --- Build current snapshot ---
$currentSnapshot = [];
foreach ($allCounters as $counter) {
    $svcId = $counter['service_id'] ?? null;
    if (!$svcId) continue;
    $currentSnapshot[$svcId] = [
        'up' => (float)($counter['up'] ?? 0),
        'down' => (float)($counter['down'] ?? 0),
    ];
}

// --- Detect anomalies ---
$anomalies = [];
$deletedCount = 0;
$errorCount = 0;

if ($prevTimestamp !== null) {
    // Delta mode: compare against previous snapshot
    $hoursElapsed = max(($now - $prevTimestamp) / 3600, 0.5); // Minimum 30 min
    $allowedGrowth = $thresholdPerHourBytes * $hoursElapsed;

    logMsg("Delta mode: {$hoursElapsed}h elapsed, allowed growth per service: " . round($allowedGrowth / 1073741824, 1) . " GB");

    foreach ($currentSnapshot as $svcId => $current) {
        $currentTotal = $current['up'] + $current['down'];

        if (isset($prevSnapshot[$svcId])) {
            $prevTotal = $prevSnapshot[$svcId]['up'] + $prevSnapshot[$svcId]['down'];
            $delta = $currentTotal - $prevTotal;

            if ($delta < 0) {
                // Negative delta — counter went backwards (corruption)
                $anomalies[] = buildAnomaly($svcId, $today, $current, $delta, 'negative_delta');
            } elseif ($delta > $allowedGrowth) {
                // Growth exceeds threshold
                $anomalies[] = buildAnomaly($svcId, $today, $current, $delta, 'excessive_growth');
            }
        } else {
            // New service not in previous snapshot — check against hourly rate from midnight
            $hoursSinceMidnight = max((float)date('G') + (float)date('i') / 60, 0.5);
            $allowedFromMidnight = $thresholdPerHourBytes * $hoursSinceMidnight;

            if ($currentTotal > $allowedFromMidnight) {
                $anomalies[] = buildAnomaly($svcId, $today, $current, $currentTotal, 'new_service_excessive');
            }
        }
    }
} else {
    // First run of the day — check totals against hours since midnight
    $hoursSinceMidnight = max((float)date('G') + (float)date('i') / 60, 0.5);
    $allowedFromMidnight = $thresholdPerHourBytes * $hoursSinceMidnight;

    logMsg("First run mode: {$hoursSinceMidnight}h since midnight, allowed total per service: " . round($allowedFromMidnight / 1073741824, 1) . " GB");

    foreach ($currentSnapshot as $svcId => $current) {
        $currentTotal = $current['up'] + $current['down'];
        if ($currentTotal > $allowedFromMidnight) {
            $anomalies[] = buildAnomaly($svcId, $today, $current, $currentTotal, 'first_run_excessive');
        }
    }
}

// --- Save current snapshot ---
$snapshotData = [
    'timestamp' => $now,
    'date' => $today,
    'counters' => $currentSnapshot,
];
file_put_contents($snapshotFile, json_encode($snapshotData));
logMsg("Snapshot saved (" . count($currentSnapshot) . " services)");

// --- Process anomalies ---
if (empty($anomalies)) {
    logMsg("No anomalies detected. All clear.");
    exit(0);
}

logMsg("Found " . count($anomalies) . " anomalous counter(s)");

// Delete anomalous counters
foreach ($anomalies as &$a) {
    $svc = $a['service_id'];
    $dt = $a['date'];

    logMsg("ANOMALY: Service #{$svc} — {$dt} — " . round($a['delta'] / 1073741824, 2) . " GB delta ({$a['reason']})");

    if (!$dryRun) {
        $deleted = apiDelete("admin/customers/customer-traffic-counter/{$svc}--{$dt}");
        if ($deleted) {
            $a['deleted'] = true;
            $deletedCount++;
            logMsg("  → DELETED");
        } else {
            $errorCount++;
            logMsg("  → FAILED to delete");
        }
    } else {
        logMsg("  → DRY RUN: Would delete");
    }
}
unset($a);

// --- Send Slack alert ---
logMsg("Summary: " . count($anomalies) . " anomalies, {$deletedCount} deleted, {$errorCount} failed");
sendSlackAlert($anomalies, $dryRun, $deletedCount, $errorCount);

logMsg("Done.");
exit($errorCount > 0 ? 1 : 0);


// ============================================================
// Functions
// ============================================================

function buildAnomaly(string $svcId, string $date, array $current, float $delta, string $reason): array
{
    return [
        'service_id' => $svcId,
        'date' => $date,
        'up' => $current['up'],
        'down' => $current['down'],
        'total' => $current['up'] + $current['down'],
        'delta' => $delta,
        'reason' => $reason,
        'deleted' => false,
    ];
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
function sendSlackAlert(array $anomalies, bool $dryRun, int $deletedCount, int $errorCount): void
{
    global $slackWebhookUrl, $splynxAdminUrl;

    if (empty($slackWebhookUrl)) {
        logMsg("WARNING: No Slack webhook configured");
        return;
    }

    $prefix = $dryRun ? ':eyes: *Traffic Guard (DRY RUN)*' : ':rotating_light: *Traffic Guard Alert*';
    $summary = count($anomalies) . " anomalous traffic counter(s) detected";
    if (!$dryRun) {
        $summary .= " — {$deletedCount} deleted";
        if ($errorCount > 0) $summary .= ", {$errorCount} failed";
    }

    $lines = ["{$prefix}\n{$summary}\n"];

    foreach ($anomalies as $a) {
        $deltaGB = round(abs($a['delta']) / 1073741824, 2);
        $status = $dryRun ? 'would delete' : ($a['deleted'] ? '✅ deleted' : '❌ failed');
        $lines[] = "• Service #{$a['service_id']} — {$a['date']} — *{$deltaGB} GB* delta ({$a['reason']}) [{$status}]";
    }

    $text = implode("\n", $lines);

    $payload = [
        'text' => strip_tags("Traffic Guard: {$summary}"),
        'blocks' => [
            ['type' => 'section', 'text' => ['type' => 'mrkdwn', 'text' => $text]],
            ['type' => 'context', 'elements' => [
                ['type' => 'mrkdwn', 'text' => '_Threshold: ' . $GLOBALS['thresholdPerHourGB'] . ' GB/hour — ' . date('Y-m-d H:i:s') . '_']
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
