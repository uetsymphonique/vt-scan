import csv
import argparse
import os

def process_and_label_results(input_file, output_file):
    """
    Reads a VirusTotal CSV report, adds a 'label' column based on specific rules,
    and writes the result to a new CSV file.

    Labeling Logic:
    - 'malware': If 'malicious' > 0 or 'suspicious' > 0.
    - 'benign': If the status indicates the hash was found AND it's not malware.
    - 'cancelled': For all other cases (errors, upload failures, etc.).
    """
    try:
        # Open the input file for reading and the output file for writing
        with open(input_file, 'r', newline='', encoding='utf-8') as infile, \
             open(output_file, 'w', newline='', encoding='utf-8') as outfile:

            reader = csv.DictReader(infile)
            
            # Prepare fieldnames for the output file
            original_fieldnames = reader.fieldnames if reader.fieldnames else []
            
            # Add the 'label' column if it doesn't already exist
            if 'label' not in original_fieldnames:
                new_fieldnames = original_fieldnames + ['label']
            else:
                new_fieldnames = original_fieldnames

            writer = csv.DictWriter(outfile, fieldnames=new_fieldnames)
            writer.writeheader()

            # Process each row in the input file
            for row in reader:
                # Get values from columns, defaulting to '0' if missing or empty
                try:
                    # Convert to integer for comparison
                    malicious_count = int(row.get('malicious', '0') or '0')
                    suspicious_count = int(row.get('suspicious', '0') or '0')
                except (ValueError, TypeError):
                    # Handle cases where the value is not a number
                    malicious_count = 0
                    suspicious_count = 0
                
                status = row.get('status', '').lower()

                # Apply labeling rules in order of precedence
                if malicious_count > 0 or suspicious_count > 0:
                    row['label'] = 'malware'
                elif 'found' in status:
                    row['label'] = 'benign'
                else:
                    row['label'] = 'cancelled'
                
                # Write the updated row to the output file
                writer.writerow(row)

        print(f"[+]Processing complete!")
        print(f"   Input file:   {input_file}")
        print(f"   Output file:  {output_file}")

    except FileNotFoundError:
        print(f"[-]ERROR: The input file was not found at '{input_file}'")
    except Exception as e:
        print(f"[-]An unexpected error occurred: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Process a VirusTotal CSV report to label entries as 'malware', 'benign', or 'cancelled'.",
        formatter_class=argparse.RawTextHelpFormatter # Helps with line breaks in the help text
    )
    parser.add_argument("input_csv", help="Path to the input CSV file (e.g., virustotal_report.csv).")
    parser.add_argument(
        "-o", "--output",
        help="Path for the output CSV file.\n(Default: adds '_labelled' to the end of the input filename)."
    )
    
    args = parser.parse_args()

    # Automatically generate an output filename if not provided
    if args.output:
        output_csv_path = args.output
    else:
        # Split the filename and extension to insert '_labelled' in between
        base, ext = os.path.splitext(args.input_csv)
        output_csv_path = f"{base}_labelled{ext}"

    process_and_label_results(args.input_csv, output_csv_path)