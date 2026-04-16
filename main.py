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
            score -= 1

    return score

def SingleXOR(Input):
    # input string to btyes
    istb = hex_to_bytes(Input)
    best_score = float('-inf')
    best_key = None
    best_result = None
    for key in range(256):
        key_byte = bytes([key])
        result_bytes = XOR(istb, key_byte)
        
        score = english_score(result_bytes)

        if score > best_score:
            best_score = score
            best_key = key
            best_result = result_bytes

    return best_key, best_result, best_score

# see how many bits differ, hope we XOR out each key (for smaller score)
def hamming_distance(b1, b2):
    distance = 0
    for x, y in zip(b1, b2):
        diff = x ^ y
        distance += bin(diff).count('1')
    return distance

def find_key_length(ciphertext):
    keysize_scores = []

    # check if all the keys aligned and k0, k1, ... cancel out (by using a hamming distance), smaller distances will be caused from key being aligned canceling out the keys in the XOR
    for keysize in range(2, 41):
        # get chunks such as ciphertext[0::5] -> chunk 1, if keysize is 5, we onlt need the first couple of chunks to find the best key length
        chunks = [ciphertext[i:i+keysize] for i in range(0, keysize * 4, keysize)]

        # make sure chunks are same size and has at least 2 chunks so hamming distance will work correctly
        if len(chunks) < 2 or len(chunks[-1]) != keysize:
            continue

        distances = []
        for i in range(len(chunks) - 1):
            dist = hamming_distance(chunks[i], chunks[i+1])
            distances.append(dist / keysize)

        avg_distance = sum(distances) / len(distances)
        keysize_scores.append((avg_distance, keysize))

    # get top 3 key sizes
    keysize_scores.sort()
    top_sizes = []
    for i in range(3):
        top_sizes.append(keysize_scores[i][1])

    return top_sizes

# similar to part B, finding the best key that goes with that block
def solve_single_byte(block):
    best_score = float('-inf')
    best_key = None

    for key in range(256):
        decoded = bytes([b ^ key for b in block])
        score = english_score(decoded)

        if score > best_score:
            best_score = score
            best_key = key

    return best_key

def multiByteXOR(Input):
    ciphertext = base64_to_bytes(Input)
    key_lengths = find_key_length(ciphertext)

    best_score = float('-inf')
    best_key = None
    best_result = None

    #try the best few keys
    for keysize in key_lengths:
        key = []

        # transpose blocks (go by block and find the best key (byte) for that block then append it)
        # block 0; all bytes encrypted with key[0] (best key found for that block)...
        for i in range(keysize):
            block = ciphertext[i::keysize]
            key_byte = solve_single_byte(block)
            key.append(key_byte)

        key_bytes = bytes(key)

        # decrypt full ciphertext
        decrypted = XOR(ciphertext, key_bytes)
        score = english_score(decrypted)

        if score > best_score:
            best_score = score
            best_key = key_bytes
            best_result = decrypted

    return best_key, best_result

def Vigenere(Input):
    pass

def main():
    best_overall_score = float('-inf')
    best_overall_result = None
    best_overall_key = None
    best_overall_line = None

    with open("Lab0.TaskII.B.txt", "r") as fileB:
        for line in fileB:
            line = line.strip()

            key, result, score = SingleXOR(line)

            if score > best_overall_score:
                best_overall_score = score
                best_overall_key = key
                best_overall_result = result
                best_overall_line = line

    print("PART B: \n")
    print(f"best key: {best_overall_key} \n")
    print(f"best result: {best_overall_result}\n")
    print(f"best line: {best_overall_line}\n")

    with open("Lab0.TaskII.C.txt", "r") as fileC:
        data = fileC.read().replace("\n", "")
    
    key, plaintext = multiByteXOR(data)

    print("PART C: \n")
    print("Key bytes:", key)
    print("Key text", key.decode(errors="ignore"))
    print("Plaintext:")
    print(plaintext.decode(errors="ignore"))
    


if __name__ == "__main__":
    main()

    