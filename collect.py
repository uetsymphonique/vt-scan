import os
import csv
import shutil
import argparse

def collect_malware_samples(csv_path, destination_root):
    """
    Reads a labeled CSV file, finds all entries marked as 'malware', and copies
    them to a destination directory, renaming and organizing them by file type.

    Args:
        csv_path (str): Path to the input CSV file (e.g., 'report_labelled.csv').
        destination_root (str): The root directory where malware samples will be copied.
    """
    # Ensure the main destination directory exists
    os.makedirs(destination_root, exist_ok=True)
    print(f"Destination directory set to: {destination_root}")

    copied_count = 0
    skipped_count = 0
    
    try:
        with open(csv_path, 'r', newline='', encoding='utf-8') as infile:
            reader = csv.DictReader(infile)
            
            # Filter for malware entries first to get a total count
            malware_entries = [row for row in reader if row.get('label', '').lower() == 'malware']
            total_to_copy = len(malware_entries)

            if total_to_copy == 0:
                print("No files labeled as 'malware' found in the CSV. Exiting.")
                return

            print(f"Found {total_to_copy} malware file(s) to process...")

            for i, row in enumerate(malware_entries):
                original_path = row.get('file_path')
                
                if not original_path:
                    print(f"[{i+1}/{total_to_copy}] SKIPPING: Row has no 'file_path' entry.")
                    skipped_count += 1
                    continue

                # --- Check if the source file exists ---
                if not os.path.exists(original_path):
                    print(f"[{i+1}/{total_to_copy}] SKIPPING: Source file not found at '{original_path}'")
                    skipped_count += 1
                    continue

                # --- Determine the new filename and extension ---
                original_filename = os.path.basename(original_path)
                new_filename = original_filename

                # 1. Strip junk extensions
                if new_filename.lower().endswith('.sc'):
                    new_filename = new_filename[:-3]
                elif new_filename.lower().endswith('.sample'):
                    new_filename = new_filename[:-7]

                # 2. Determine the true extension and subfolder
                _ , file_ext = os.path.splitext(new_filename)

                if file_ext:  # If an extension exists (e.g., '.exe', '.pdf')
                    subfolder_name = file_ext[1:].lower() # Use 'exe', not '.exe'
                else:  # If there's no extension after stripping
                    subfolder_name = 'others'
                
                # --- Prepare destination and copy the file ---
                destination_subfolder = os.path.join(destination_root, subfolder_name)
                os.makedirs(destination_subfolder, exist_ok=True)
                
                final_destination_path = os.path.join(destination_subfolder, new_filename)

                try:
                    shutil.copy2(original_path, final_destination_path)
                    print(f"[{i+1}/{total_to_copy}] COPIED: '{original_filename}' -> '{os.path.join(subfolder_name, new_filename)}'")
                    copied_count += 1
                except Exception as e:
                    print(f"[{i+1}/{total_to_copy}] FAILED to copy '{original_filename}': {e}")
                    skipped_count += 1

    except FileNotFoundError:
        print(f"[-]ERROR: The input CSV file was not found at '{csv_path}'")
        return
    except Exception as e:
        print(f"[-]An unexpected error occurred: {e}")
        return
    
    print("\n" + "="*40)
    print("      Collection Summary")
    print("="*40)
    print(f"Successfully copied: {copied_count} file(s)")
    print(f"Skipped or failed:  {skipped_count} file(s)")
    print("="*40)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Collects files labeled as 'malware' from a CSV report into an organized directory structure."
    )
    parser.add_argument("input_csv", help="Path to the labeled input CSV file (e.g., virustotal_report_labelled.csv).")
    parser.add_argument("destination_dir", help="The directory where malware samples will be copied and organized.")
    
    args = parser.parse_args()
    
    collect_malware_samples(args.input_csv, args.destination_dir)