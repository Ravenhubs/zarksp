<?php
// Simple log viewer (password protected)
$password = 'your-secure-password-here'; // Change this!

// Check authentication
if (!isset($_SERVER['PHP_AUTH_USER']) || $_SERVER['PHP_AUTH_PW'] !== $password) {
    header('WWW-Authenticate: Basic realm="Log Viewer"');
    header('HTTP/1.0 401 Unauthorized');
    echo 'Authentication required';
    exit;
}

// Get log files
$logDir = __DIR__ . '/../logs';
$logs = glob($logDir . '/*.json');

// Sort by date (newest first)
usort($logs, function($a, $b) {
    return filemtime($b) - filemtime($a);
});

// Get latest log
$latestLog = $logs[0] ?? null;
$data = [];
if ($latestLog) {
    $data = json_decode(file_get_contents($latestLog), true) ?? [];
}

// Count VPN users
$vpnCount = 0;
foreach ($data as $entry) {
    if (isset($entry['geo']['vpn_analysis']['is_vpn']) && $entry['geo']['vpn_analysis']['is_vpn']) {
        $vpnCount++;
    }
}
?>
<!DOCTYPE html>
<html>
<head>
    <title>IP Logger - View Logs</title>
    <style>
        * {
            font-family: 'Courier New', monospace;
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        body {
            background: #0a0a0a;
            color: #00ff00;
            padding: 20px;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
        }
        h1 {
            color: #00ff00;
            border-bottom: 2px solid #00ff00;
            padding-bottom: 10px;
            margin-bottom: 20px;
            font-size: 24px;
        }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: #1a1a1a;
            padding: 15px;
            border: 1px solid #00ff00;
            border-radius: 5px;
        }
        .stat-value {
            font-size: 28px;
            font-weight: bold;
            color: #00ff00;
        }
        .stat-label {
            color: #666;
            font-size: 12px;
            text-transform: uppercase;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            background: #1a1a1a;
            font-size: 12px;
        }
        th {
            background: #00ff00;
            color: #000;
            padding: 10px;
            text-align: left;
            position: sticky;
            top: 0;
        }
        td {
            padding: 10px;
            border-bottom: 1px solid #333;
            color: #00ff00;
        }
        tr:hover {
            background: #2a2a2a;
        }
        .vpn-badge {
            background: #ff0000;
            color: #fff;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 10px;
            font-weight: bold;
        }
        .no-vpn {
            background: #00ff00;
            color: #000;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 10px;
        }
        .ip-address {
            font-family: 'Courier New', monospace;
            font-weight: bold;
        }
        .timestamp {
            color: #666;
        }
        .view-toggle {
            margin-bottom: 20px;
        }
        .view-toggle button {
            background: #1a1a1a;
            color: #00ff00;
            border: 1px solid #00ff00;
            padding: 8px 16px;
            cursor: pointer;
            margin-right: 10px;
        }
        .view-toggle button.active {
            background: #00ff00;
            color: #000;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 IP LOGGER - VISITOR LOGS</h1>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value"><?php echo count($data); ?></div>
                <div class="stat-label">Total Visits</div>
            </div>
            <div class="stat-card">
                <div class="stat-value"><?php echo $vpnCount; ?></div>
                <div class="stat-label">VPN/Proxy Users</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">
                    <?php 
                    $uniqueIPs = array_unique(array_column($data, 'ip'));
                    echo count($uniqueIPs);
                    ?>
                </div>
                <div class="stat-label">Unique IPs</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">
                    <?php
                    $latest = end($data);
                    echo $latest ? date('H:i:s', strtotime($latest['timestamp'])) : 'N/A';
                    ?>
                </div>
                <div class="stat-label">Last Visit</div>
            </div>
        </div>
        
        <div class="view-toggle">
            <button class="active" onclick="showTable()">Table View</button>
            <button onclick="showRaw()">Raw JSON</button>
        </div>
        
        <div id="tableView">
            <table>
                <thead>
                    <tr>
                        <th>Timestamp</th>
                        <th>IP Address</th>
                        <th>Location</th>
                        <th>ISP</th>
                        <th>VPN Status</th>
                        <th>Confidence</th>
                        <th>User Agent</th>
                        <th>Browser Data</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach (array_reverse($data) as $entry): ?>
                    <tr>
                        <td class="timestamp"><?php echo htmlspecialchars($entry['timestamp'] ?? ''); ?></td>
                        <td class="ip-address"><?php echo htmlspecialchars($entry['ip'] ?? ''); ?></td>
                        <td>
                            <?php 
                            $city = $entry['geo']['geo']['city'] ?? $entry['geo']['city'] ?? '';
                            $country = $entry['geo']['geo']['country'] ?? $entry['geo']['country_name'] ?? '';
                            echo htmlspecialchars($city . ', ' . $country);
                            ?>
                        </td>
                        <td><?php echo htmlspecialchars($entry['geo']['geo']['isp'] ?? $entry['geo']['org'] ?? 'Unknown'); ?></td>
                        <td>
                            <?php if (isset($entry['geo']['vpn_analysis']['is_vpn']) && $entry['geo']['vpn_analysis']['is_vpn']): ?>
                                <span class="vpn-badge">VPN DETECTED</span>
                            <?php else: ?>
                                <span class="no-vpn">No VPN</span>
                            <?php endif; ?>
                        </td>
                        <td><?php echo ($entry['geo']['vpn_analysis']['confidence'] ?? 0) . '%'; ?></td>
                        <td style="max-width: 200px; overflow: hidden; text-overflow: ellipsis;">
                            <?php echo htmlspecialchars(substr($entry['user_agent'] ?? '', 0, 50)) . '...'; ?>
                        </td>
                        <td>
                            <?php if (!empty($entry['browser_data'])): ?>
                                <details>
                                    <summary>View Data</summary>
                                    <pre style="font-size: 10px; max-height: 200px; overflow: auto;">
                                        <?php echo htmlspecialchars(json_encode($entry['browser_data'], JSON_PRETTY_PRINT)); ?>
                                    </pre>
                                </details>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        
        <div id="rawView" style="display: none;">
            <pre style="background: #1a1a1a; padding: 20px; overflow: auto; max-height: 600px;">
<?php echo htmlspecialchars(json_encode($data, JSON_PRETTY_PRINT)); ?>
            </pre>
        </div>
    </div>
    
    <script>
        function showTable() {
            document.getElementById('tableView').style.display = 'block';
            document.getElementById('rawView').style.display = 'none';
            document.querySelectorAll('.view-toggle button')[0].classList.add('active');
            document.querySelectorAll('.view-toggle button')[1].classList.remove('active');
        }
        
        function showRaw() {
            document.getElementById('tableView').style.display = 'none';
            document.getElementById('rawView').style.display = 'block';
            document.querySelectorAll('.view-toggle button')[0].classList.remove('active');
            document.querySelectorAll('.view-toggle button')[1].classList.add('active');
        }
        
        // Auto refresh every 30 seconds
        setTimeout(() => {
            location.reload();
        }, 30000);
    </script>
</body>
</html>
