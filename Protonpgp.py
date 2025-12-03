import requests
import base64
import struct
import datetime
import sys

def get_proton_key_date(email):
    print(f"Searching for the key for : {email}")
    url = f"https://api.protonmail.ch/pks/lookup?op=get&search={email}"
    try:
        response = requests.get(url, timeout=10)
    except requests.exceptions.RequestException as e:
        return f"Connection error : {e}"
    if "BEGIN PGP PUBLIC KEY BLOCK" not in response.text:
        return "No key found (Account doesn't exist or key is hidden)."

    pgp_data = response.text
    header = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
    footer = "-----END PGP PUBLIC KEY BLOCK-----"
    

    try:
        start_idx = pgp_data.find(header) + len(header)
        end_idx = pgp_data.find(footer)
        body = pgp_data[start_idx:end_idx].strip()
        parts = body.split('\n\n', 1)
        if len(parts) > 1:
            b64_str = parts[1].replace('\n', '')
        else:
            b64_str = parts[0].replace('\n', '')

        key_bytes = base64.b64decode(b64_str)

    except Exception as e:
        return f"Error parsing the PGP block : {e}"

    found_date = None
    
    for i in range(5):
        if key_bytes[i] == 0x04:
            try:
                timestamp_bytes = key_bytes[i+1 : i+5]
                timestamp = struct.unpack(">I", timestamp_bytes)[0] 
                # 2013 - today
                if 1356998400 < timestamp < 2000000000:
                    found_date = datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc)
                    break
            except:
                continue

    if found_date:
        return f"Creation date found : \n{found_date.strftime('%d/%m/%Y at %H:%M:%S')} (UTC)"
    else:
        return "Impossible to extract a valid date (Unknown key format)."

if __name__ == "__main__":
    if len(sys.argv) > 1:
        target = sys.argv[1] 
    else:
        target = input("Enter the Proton address (ex: target@proton.me) : ")
    result = get_proton_key_date(target)
    print(result)