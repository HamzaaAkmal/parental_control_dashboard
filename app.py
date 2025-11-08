# Blockchain Parental Control Dashboard Server
# Flask-based REST API for receiving and displaying parental control violations

from flask import Flask, request, jsonify, render_template, send_from_directory
from flask_cors import CORS
from datetime import datetime
import json
import hashlib
import os
from pathlib import Path

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Data storage (use database in production)
DATA_DIR = Path("blockchain_data")
DATA_DIR.mkdir(exist_ok=True)

def verify_blockchain_integrity(blocks):
    """Verify the integrity of a blockchain."""
    if not blocks:
        return True
    
    # Verify genesis block
    if blocks[0].get('previousHash') != '0':
        return False
    
    # Verify each subsequent block
    for i in range(1, len(blocks)):
        current = blocks[i]
        previous = blocks[i - 1]
        
        # Check if previous hash matches
        if current['previousHash'] != previous['hash']:
            return False
        
        # Verify block hash
        data = f"{current['deviceId']}:{current['appName']}:{current['keyword']}:{current['timestamp']}"
        calculated_hash = hashlib.sha256(
            f"{current['index']}:{current['previousHash']}:{data}:{current['nonce']}".encode()
        ).hexdigest()
        
        if calculated_hash != current['hash']:
            return False
        
        # Verify proof of work (4 leading zeros)
        if not current['hash'].startswith('0000'):
            return False
    
    return True

@app.route('/')
def index():
    """Serve the parental dashboard homepage."""
    return render_template('index.html')

@app.route('/api/sync', methods=['POST'])
def sync_blockchain():
    """
    Receive blockchain data from mobile devices.
    
    Expected payload:
    {
        "device_key": "18-segment blockchain key",
        "blockchain_data": {...},
        "app_version": "1.0.0",
        "sync_timestamp": 1234567890
    }
    """
    try:
        data = request.get_json()
        
        if not data or 'device_key' not in data or 'blockchain_data' not in data:
            return jsonify({'error': 'Missing required fields'}), 400
        
        device_key = data['device_key']
        blockchain_data = data['blockchain_data']
        
        # Validate blockchain key format
        key_segments = device_key.split('-')
        if len(key_segments) != 18:
            return jsonify({'error': 'Invalid blockchain key format'}), 400
        
        # Verify blockchain integrity
        blocks = blockchain_data.get('blocks', [])
        if not verify_blockchain_integrity(blocks):
            return jsonify({'error': 'Blockchain integrity verification failed'}), 400
        
        # Store the blockchain data
        device_file = DATA_DIR / f"{device_key}.json"
        
        storage_data = {
            'device_key': device_key,
            'device_id': blockchain_data.get('device_id'),
            'blocks': blocks,
            'last_sync': datetime.now().isoformat(),
            'app_version': data.get('app_version', 'unknown'),
            'integrity_verified': True
        }
        
        with open(device_file, 'w') as f:
            json.dump(storage_data, f, indent=2)
        
        print(f"✅ Blockchain synced successfully for device: {device_key[:20]}...")
        print(f"   Total violations: {len(blocks)}")
        
        return jsonify({
            'status': 'success',
            'message': 'Blockchain data synced successfully',
            'violations_count': len(blocks),
            'timestamp': datetime.now().isoformat()
        }), 200
        
    except Exception as e:
        print(f"❌ Error syncing blockchain: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/dashboard/<device_key>', methods=['GET'])
def get_dashboard_data(device_key):
    """
    Retrieve dashboard data for a specific device key.
    Parents use this endpoint to view violations.
    """
    try:
        # Validate key format
        key_segments = device_key.split('-')
        if len(key_segments) != 18:
            return jsonify({'error': 'Invalid blockchain key format'}), 400
        
        # Check if device data exists
        device_file = DATA_DIR / f"{device_key}.json"
        
        if not device_file.exists():
            return jsonify({
                'error': 'Device not found',
                'message': 'No data found for this blockchain key. Make sure the device has synced at least once.'
            }), 404
        
        # Load device data
        with open(device_file, 'r') as f:
            device_data = json.load(f)
        
        # Verify blockchain integrity again
        blocks = device_data.get('blocks', [])
        integrity_ok = verify_blockchain_integrity(blocks)
        
        # Process violations for display
        violations = []
        for block in blocks:
            violations.append({
                'id': block['index'],
                'device_id': block['deviceId'],
                'app_name': block['appName'],
                'keyword': block['keyword'],
                'timestamp': block['timestamp'],
                'date': datetime.fromtimestamp(block['timestamp'] / 1000).strftime('%Y-%m-%d %H:%M:%S'),
                'hash': block['hash']
            })
        
        # Sort by timestamp (newest first)
        violations.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return jsonify({
            'device_key': device_key,
            'device_id': device_data.get('device_id'),
            'violations': violations,
            'total_violations': len(violations),
            'last_sync': device_data.get('last_sync'),
            'app_version': device_data.get('app_version'),
            'blockchain_integrity': integrity_ok,
            'message': 'Data retrieved successfully'
        }), 200
        
    except Exception as e:
        print(f"❌ Error retrieving dashboard data: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats/<device_key>', methods=['GET'])
def get_device_stats(device_key):
    """Get statistics for a device."""
    try:
        device_file = DATA_DIR / f"{device_key}.json"
        
        if not device_file.exists():
            return jsonify({'error': 'Device not found'}), 404
        
        with open(device_file, 'r') as f:
            device_data = json.load(f)
        
        blocks = device_data.get('blocks', [])
        
        # Calculate statistics
        app_counts = {}
        keyword_counts = {}
        hourly_distribution = [0] * 24
        
        for block in blocks:
            # Count by app
            app_name = block['appName']
            app_counts[app_name] = app_counts.get(app_name, 0) + 1
            
            # Count by keyword
            keyword = block['keyword']
            keyword_counts[keyword] = keyword_counts.get(keyword, 0) + 1
            
            # Hourly distribution
            hour = datetime.fromtimestamp(block['timestamp'] / 1000).hour
            hourly_distribution[hour] += 1
        
        return jsonify({
            'total_violations': len(blocks),
            'app_breakdown': app_counts,
            'keyword_breakdown': keyword_counts,
            'hourly_distribution': hourly_distribution,
            'last_sync': device_data.get('last_sync')
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/verify/<device_key>', methods=['GET'])
def verify_blockchain(device_key):
    """Verify blockchain integrity for a device."""
    try:
        device_file = DATA_DIR / f"{device_key}.json"
        
        if not device_file.exists():
            return jsonify({'error': 'Device not found'}), 404
        
        with open(device_file, 'r') as f:
            device_data = json.load(f)
        
        blocks = device_data.get('blocks', [])
        is_valid = verify_blockchain_integrity(blocks)
        
        return jsonify({
            'blockchain_valid': is_valid,
            'total_blocks': len(blocks),
            'message': 'Blockchain integrity verified' if is_valid else 'Blockchain integrity check failed'
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'service': 'Blockchain Parental Control Dashboard',
        'timestamp': datetime.now().isoformat()
    }), 200

if __name__ == '__main__':
    print("🚀 Starting Blockchain Parental Control Dashboard Server...")
    print("📡 Server will listen on http://0.0.0.0:5000")
    print("🔗 API Endpoints:")
    print("   POST /api/sync - Receive blockchain data from devices")
    print("   GET  /api/dashboard/<key> - Get violation data")
    print("   GET  /api/stats/<key> - Get device statistics")
    print("   GET  /api/verify/<key> - Verify blockchain integrity")
    print("   GET  /health - Health check")
    print("🌐 Web Dashboard: http://localhost:5000")
    print("\n✅ Server is ready!")
    
    # Run the server
    app.run(host='0.0.0.0', port=5000, debug=True)
