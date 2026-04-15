import base64

def bytes_to_hex(b):
    return b.hex()

def hex_to_bytes(s):
    return bytes.fromhex(s)

# base64 turns binary data such as bytes and turns them into a safely stored text string
def bytes_to_base64(b):
    return base64.b64encode(b).decode()

def base64_to_bytes(s):
    return base64.b64decode(s)

# Notes to self
# Encrypt: cipher = plaintext XOR key
# Decrypt: plaintext = cipher XOR key

# Implement XOR
def XOR(Input, Key):
    result = []
    for i in range(len(Input)):
        key_idx = i % len(Key)
        result.append(Input[i] ^ Key[key_idx])

    return bytes(result)

# Implement Single-byte XOR
def english_score(data):
    score = 0
    for b in data:
        c = chr(b)
        if c.isalpha():
            score += 2
        if c == ' ':
            score += 3
        # based off of Frequency Analysis I went with anything .7 or higher
        if c in "aAeEoOtTiI":
            score += 2
        if c.isprintable():
            score += 1
        else:
            score -= 5

    return score

def SingleXOR(Input):
    # input string to btyes
    istb = hex_to_bytes(Input)
    best_score = float('-inf')
    best_key = None
    best_result = None
    for key in range(256):
        result = []
        for byte in istb:
            result.append(byte ^ key)
        
        result_bytes = bytes(result)
        score = english_score(result_bytes)

        if score > best_score:
            best_score = score
            best_key = key
            best_result = result_bytes

    return best_key, best_result, best_score
        

def main():
    best_overall_score = float('-inf')
    best_overall_result = None
    best_overall_key = None
    best_overall_line = None

    with open("Lab0.TaskII.B.txt", "r") as file:
        for line in file:
            line = line.strip()

            key, result, score = SingleXOR(line)

            if score > best_overall_score:
                best_overall_score = score
                best_overall_key = key
                best_overall_result = result
                best_overall_line = line
    
    print(f"best key: {best_overall_key} \n")
    print(f"best result: {best_overall_result}\n")
    print(f"best line: {best_overall_line}\n")


if __name__ == "__main__":
    main()

    