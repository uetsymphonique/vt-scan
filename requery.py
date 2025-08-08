import os
import requests
import time
import json
import argparse
import csv
import urllib3
import random
from urllib3.exceptions import InsecureRequestWarning

# ==============================================================================
# Python script to retry failed lookups from a virustotal_report.csv.
#
# FINAL VERSION: The delay and API handling logic has been fully synchronized
# with the primary query script to provide robust protection against API
# quota limits.
# ==============================================================================

# Disable insecure request warnings
urllib3.disable_warnings(InsecureRequestWarning)

# --- CONFIGURATION (Rate-Limiting & API Handling) ---
API_KEYS = [
    "1",
    "2",
    "3",
    "4"
]
# Mechanism 1: Fixed delay between processing each file.
DELAY_SECONDS = 6
# Mechanism 2: A longer delay to wait for analysis of newly uploaded files.
RETRY_DELAY_SECONDS = 10
# --- END OF CONFIGURATION ---

def apply_random_delay():
    """
    Mechanism 3: Has a 20% chance of applying an additional random delay
    before each API call to avoid predictable request patterns.
    """
    if random.random() <= 0.20:
        extra_delay = random.randint(7, 15)
        print(f"    -> Applying random additional delay of {extra_delay} seconds...")
        time.sleep(extra_delay)

def lookup_hash(file_hash, api_key):
    """Performs a hash lookup, applying a random delay before the request."""
    apply_random_delay() # Apply delay before the API call
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    print(f"    Querying hash: {file_hash[:20]}...")
    try:
        response = requests.get(url, headers=headers, verify=False)
        return response
    except requests.exceptions.RequestException as e:
        print(f"    CONNECTION ERROR: {e}")
        return None

def upload_file_for_analysis(file_path, api_key):
    """Uploads a file, applying a random delay before the API calls."""
    if not os.path.exists(file_path):
        print(f"    UPLOAD FAILED: Original file not found at '{file_path}'")
        return False
        
    apply_random_delay() # Apply delay before the first API call
    print("    Getting new upload URL...")
    headers = {"x-apikey": api_key}
    try:
        # Request for upload URL
        response = requests.get("https://www.virustotal.com/api/v3/files/upload_url", headers=headers, verify=False)
        response.raise_for_status()
        upload_url = response.json().get('data')

        # Actual file upload
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            upload_response = requests.post(upload_url, headers=headers, files=files, verify=False)
            upload_response.raise_for_status()
        print("    SUCCESS: File was uploaded for analysis.")
        return True
    except requests.exceptions.RequestException as e:
        if e.response and e.response.status_code == 429:
             print(f"    UPLOAD FAILED: API quota exceeded.")
        else:
             print(f"    UPLOAD FAILED: {e}")
        return False

def main(input_csv_path):
    """Main function to run the retry script."""
    if not os.path.exists(input_csv_path):
        print(f"Error: Input file not found at '{input_csv_path}'")
        return

    all_rows = []
    failed_entries = []
    fieldnames = []
    try:
        with open(input_csv_path, 'r', newline='', encoding='utf-8') as infile:
            reader = csv.DictReader(infile)
            fieldnames = reader.fieldnames or []
            for row in reader:
                all_rows.append(row)
                # Any status that isn't a clear success is marked for retry.
                status = row.get('status', '').lower()
                if 'found' not in status:
                    failed_entries.append(row)
    except Exception as e:
        print(f"An error occurred while reading the CSV file '{input_csv_path}': {e}")
        return

    if not failed_entries:
        print("No entries need retrying. All statuses are 'Found'. Exiting.")
        return

    total_retries = len(failed_entries)
    key_index = 0
    files_for_second_pass = []
    
    print(f"Found {total_retries} entries to retry. Starting Pass 1 (Retry & Upload)...")

    # Pass 1: Retry lookups and upload if necessary
    for i, entry in enumerate(failed_entries):
        print("------------------------------------------------------------")
        print(f"[{i + 1}/{total_retries}] Retrying file: {entry['file_path']}")

        # Mechanism 4: Rotate API key for each file processed.
        current_api_key = API_KEYS[key_index]
        print(f"Using Key #{key_index + 1}")
        
        file_hash = entry['sha256_hash']
        response = lookup_hash(file_hash, current_api_key)
        
        # Find the record in the main list to update it
        record_to_update = next((r for r in all_rows if r['sha256_hash'] == file_hash), None)
        if not record_to_update:
            continue

        if response and response.status_code == 200:
            result = response.json()
            stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            record_to_update.update(stats)
            record_to_update['status'] = 'Found on retry'
            print("    SUCCESS: Found a report on retry.")
        elif response and response.status_code == 404:
            print("    NOTICE: Hash not found. Attempting to upload.")
            upload_success = upload_file_for_analysis(entry['file_path'], current_api_key)
            if upload_success:
                files_for_second_pass.append(entry)
                record_to_update['status'] = 'Uploaded, pending retry'
            else:
                record_to_update['status'] = 'Upload Failed'
        else:
            error_msg = f'API Error {response.status_code}' if response else 'Connection Error'
            record_to_update['status'] = f'{error_msg} (retry failed)'
            print(f"    ERROR: Retry attempt failed.")
        
        key_index = (key_index + 1) % len(API_KEYS)
        if i < total_retries - 1:
            print(f"Pausing for {DELAY_SECONDS} seconds...")
            time.sleep(DELAY_SECONDS)

    # Pass 2: Re-query for files that were just uploaded
    if files_for_second_pass:
        print("\n============================================================")
        print(f"Pass 1 complete. Starting Pass 2 for {len(files_for_second_pass)} uploaded files.")
        print("============================================================")
        time.sleep(RETRY_DELAY_SECONDS)

        for i, entry_to_requery in enumerate(files_for_second_pass):
            file_hash = entry_to_requery['sha256_hash']
            print(f"[{i + 1}/{len(files_for_second_pass)}] Re-querying: {entry_to_requery['file_path']}")
            current_api_key = API_KEYS[key_index]
            print(f"Using Key #{key_index + 1}")
            
            response = lookup_hash(file_hash, current_api_key)

            record_to_update = next((r for r in all_rows if r['sha256_hash'] == file_hash), None)
            if not record_to_update:
                continue

            if response and response.status_code == 200:
                result = response.json()
                stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                record_to_update.update(stats)
                record_to_update['status'] = 'Found after upload'
                print("    SUCCESS: Found report after upload.")
            else:
                record_to_update['status'] = 'Retried but no report found'
                print("    NOTICE: Re-query did not find a report yet.")
            
            key_index = (key_index + 1) % len(API_KEYS)
            if i < len(files_for_second_pass) - 1:
                print(f"Pausing for {DELAY_SECONDS} seconds...")
                time.sleep(DELAY_SECONDS)

    # Final Step: Overwrite the original file with the updated data
    print("\n------------------------------------------------------------")
    print(f"All passes complete. Overwriting file '{input_csv_path}' with updated results.")
    try:
        with open(input_csv_path, 'w', newline='', encoding='utf-8') as outfile:
            writer = csv.DictWriter(outfile, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(all_rows)
        print("Finished!")
    except Exception as e:
        print(f"An error occurred while writing the CSV file: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Retry failed lookups from a VT report, with robust, synchronized delay logic.")
    parser.add_argument("input_csv_path", help="The full path to the virustotal_report.csv file.")
    args = parser.parse_args()
    main(args.input_csv_path)