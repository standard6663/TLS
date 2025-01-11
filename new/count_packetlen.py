import os
import re
import ast

def read_files():
    # 存储已解密明文的 (长度, 文件名) 二元组
    decrypted_length_file_pairs = []
    log_folder = 'log'
    for filename in os.listdir(log_folder):
        if filename.endswith('out.log'):
            with open(os.path.join(log_folder, filename), 'r', encoding='utf-8') as file:
                lines = file.readlines()
                for line in lines:
                    if line.startswith("    明文为"):
                        part=line.split("：")[1]
                        a_recovered = ast.literal_eval(part)
                        decrypted_length_file_pairs.append((a_recovered, filename))

    return decrypted_length_file_pairs

def group_by_length_range(pairs):
    print(len(pairs))
    grouped_pairs = {}
    interval = 500
    for pair in pairs:
        length = len(pair[0])
        group_index = (length // interval) * interval
        if group_index not in grouped_pairs:
            grouped_pairs[group_index] = []
        grouped_pairs[group_index].append(pair)
    result = []
    #print(type(grouped_pairs))
    #print("key+",grouped_pairs.keys())
    for group_index in sorted(grouped_pairs.keys()):
        group = grouped_pairs[group_index]
        interval_range = (group_index, group_index + interval - 1)
        count = len(group)
        result.append((interval_range, count))
    return result

def main():
    decrypted_length_file_pairs = read_files()
    # 按照长度从小到大排序已解密明文的二元组
    sorted_decrypted_pairs = sorted(decrypted_length_file_pairs, key=lambda x: len(x[0]))

    #print(len(sorted_undecrypted_pairs))
    result=group_by_length_range(sorted_decrypted_pairs)
    print(result)
    print("已解密明文的长度和文件名二元组（按长度排序）:")
    # for pair in sorted_decrypted_pairs:
    #     print(f"长度: {pair[0]}, 文件名: {pair[1]}")


if __name__ == "__main__":
    main()