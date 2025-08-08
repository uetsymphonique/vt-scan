import os
import hashlib
import requests
import time
import json
import argparse
import csv
import random

# ==============================================================================
# Final Python script for VirusTotal lookup with an optimized 2-pass workflow.
# Pass 1: Looks up hashes; uploads immediately on 'Not Found' using the next key.
# Pass 2: Re-queries the hashes of files that were uploaded.
# Includes a 20% chance of a random delay before each API request.
#
# FIXED: This version collects all results in memory and writes them once at
# the end to prevent duplicate rows for uploaded files.
# ==============================================================================

# --- CONFIGURATION ---
API_KEYS = [
    "1",
    "2",
    "3",
    "4"
]
DELAY_SECONDS = 6
RETRY_DELAY_SECONDS = 10
# --- END OF CONFIGURATION ---

def apply_random_delay():
    """Has a 20% chance of applying an additional random delay of 7-15 seconds."""
    if random.random() <= 0.20:
        extra_delay = random.randint(7, 15)
        print(f"    -> Applying random additional delay of {extra_delay} seconds...")
        time.sleep(extra_delay)

def calculate_sha256(file_path):
    """Calculates the SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except IOError as e:
        print(f"    ERROR: Could not read file '{os.path.basename(file_path)}': {e}")
        return None

def lookup_hash(file_hash, api_key):
    """Performs a hash lookup and returns the response."""
    apply_random_delay()
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    print(f"    Querying hash: {file_hash[:20]}...")
    try:
        response = requests.get(url, headers=headers)
        return response
    except requests.exceptions.RequestException as e:
        print(f"    CONNECTION ERROR: {e}")
        return None

def upload_file_for_analysis(file_path, api_key):
    """Uploads a file to VirusTotal for a new scan."""
    apply_random_delay()
    print("    Getting new upload URL...")
    headers = {"x-apikey": api_key}
    try:
        response = requests.get("https://www.virustotal.com/api/v3/files/upload_url", headers=headers)
        response.raise_for_status()
        upload_url = response.json().get('data')

        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            upload_response = requests.post(upload_url, headers=headers, files=files)
            upload_response.raise_for_status()
        print("    SUCCESS: File was uploaded for analysis.")
        return True
    except requests.exceptions.RequestException as e:
        if e.response and e.response.status_code == 429:
             print(f"    UPLOAD FAILED: API quota exceeded. Cannot upload more files today.")
        else:
             print(f"    UPLOAD FAILED: {e}")
        return False

def main(folder_path):
    """Main function to run the script."""
    key_index = 0
    files_to_scan = []
    all_results = [] # Store all results in memory
    files_for_second_pass = []
    output_csv_file = os.path.join(folder_path, 'virustotal_report.csv')

    if not os.path.isdir(folder_path):
        print(f"Error: The provided path '{folder_path}' is not a valid directory.")
        return
        
    print(f"Getting file list from: {folder_path}\n")
    for root, _, files in os.walk(folder_path):
        for filename in files:
            files_to_scan.append(os.path.join(root, filename))
    
    total_files = len(files_to_scan)
    if total_files == 0:
        print("No files found in the specified directory.")
        return
    
    print(f"Found {total_files} files. Starting Pass 1 (Lookup & Upload)...")

    # --- PASS 1: Initial Lookups and Immediate Uploads ---
    for i, file_path in enumerate(files_to_scan):
        print("------------------------------------------------------------")
        print(f"[{i + 1}/{total_files}] Processing file: {file_path}")

        current_api_key = API_KEYS[key_index]
        print(f"Using Key #{key_index + 1} for lookup")

        file_hash = calculate_sha256(file_path)
        if not file_hash:
            continue
        
        row_data = {'file_path': file_path, 'sha256_hash': file_hash}
        
        response = lookup_hash(file_hash, current_api_key)

        if response.json() and response.status_code == 200:
            result = response.json()
            stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            row_data.update(stats)
            row_data['status'] = 'Found'
            print(f"    SUCCESS: Found a report.")
        elif response.json() and response.status_code == 404:
            print("    NOTICE: Hash not found. Attempting to upload immediately.")
            key_index = (key_index + 1) % len(API_KEYS)
            upload_api_key = API_KEYS[key_index]
            print(f"Using Key #{key_index + 1} for upload")
            
            upload_success = upload_file_for_analysis(file_path, upload_api_key)
            if upload_success:
                files_for_second_pass.append({'path': file_path, 'hash': file_hash})
                row_data['status'] = 'Uploaded, pending retry'
            else:
                row_data['status'] = 'Upload Failed'
        else:
            row_data['status'] = 'Connection Error' if not response.json() else f'API Error {response.status_code}, response:{response.json()}'
            print(f"    ERROR: Could not process file.")
        
        all_results.append(row_data)

        key_index = (key_index + 1) % len(API_KEYS)
        if i < total_files - 1:
            print(f"Pausing for {DELAY_SECONDS} seconds...")
            time.sleep(DELAY_SECONDS)

    # --- PASS 2: Retry Lookups for files that were uploaded ---
    if files_for_second_pass:
        print("\n\n============================================================")
        print(f"Pass 1 complete. Starting Pass 2 for {len(files_for_second_pass)} uploaded files.")
        print("============================================================")
        
        print(f"Waiting {RETRY_DELAY_SECONDS} seconds before starting retry lookups...")
        time.sleep(RETRY_DELAY_SECONDS)

        for i, item_to_retry in enumerate(files_for_second_pass):
            file_path = item_to_retry['path']
            file_hash = item_to_retry['hash']
            print("------------------------------------------------------------")
            print(f"[{i + 1}/{len(files_for_second_pass)}] Re-querying: {file_path}")

            current_api_key = API_KEYS[key_index]
            print(f"Using Key #{key_index + 1} for re-query")
            
            response = lookup_hash(file_hash, current_api_key)
            
            # Find and update the existing record in memory
            for record in all_results:
                if record['sha256_hash'] == file_hash:
                    if response and response.status_code == 200:
                        result = response.json()
                        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        record.update(stats)
                        record['status'] = 'Found after upload'
                        print("    SUCCESS: Found report after upload.")
                    else:
                        record['status'] = 'Retried but no report found'
                        print("    NOTICE: Re-query did not find a report yet.")
                    break # Stop searching once updated
            
            key_index = (key_index + 1) % len(API_KEYS)
            if i < len(files_for_second_pass) - 1:
                print(f"Pausing for {DELAY_SECONDS} seconds...")
                time.sleep(DELAY_SECONDS)

    # --- FINAL STEP: Write all results to CSV file ---
    print("\n------------------------------------------------------------")
    print(f"All passes complete. Writing results to: {output_csv_file}")
    if all_results:
        with open(output_csv_file, 'w', newline='', encoding='utf-8') as csvfile:
            # Define fieldnames based on a complete record to ensure all headers are present
            fieldnames = [
                'file_path', 'sha256_hash', 'status', 'malicious', 'suspicious', 'undetected',
                'harmless', 'timeout', 'confirmed-timeout', 'failure', 'type-unsupported'
            ]
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(all_results)
        print("Finished!")
    else:
        print("No results to write.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VT lookup with 2-pass workflow (upload on not-found).")
    parser.add_argument("folder_path", help="The full path to the folder to scan.")
    args = parser.parse_args()
    main(args.folder_path)