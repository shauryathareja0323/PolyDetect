import sys
import tokenize
import re

def remove_py_comments(filename):
    with open(filename, 'r', encoding='utf-8') as f:
        tokens = list(tokenize.generate_tokens(f.readline))
    
    out = ""
    last_lineno = -1
    last_col = 0
    
    for tok in tokens:
        token_type = tok.type
        token_string = tok.string
        start_line, start_col = tok.start
        end_line, end_col = tok.end
        
        if last_lineno < 0:
            last_lineno = start_line
        
        if start_line > last_lineno:
            last_col = 0
            
        if start_col > last_col:
            out += " " * (start_col - last_col)
            
        if token_type == tokenize.COMMENT:
            pass
        else:
            out += token_string
            
        last_lineno = end_line
        last_col = end_col
        
    # Remove extra blank lines, but preserve formatting
    lines = out.split('\n')
    cleaned_lines = []
    for line in lines:
        # Skip completely empty lines if the previous line was also empty
        if not line.strip() and cleaned_lines and not cleaned_lines[-1].strip():
            continue
        cleaned_lines.append(line)
        
    with open(filename, 'w', encoding='utf-8') as f:
        f.write('\n'.join(cleaned_lines))

def remove_html_comments(filename):
    with open(filename, 'r', encoding='utf-8') as f:
        content = f.read()
    
    content = re.sub(r'<!--.*?-->', '', content, flags=re.DOTALL)
    content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)
    
    lines = content.split('\n')
    out_lines = []
    for line in lines:
        # Handle // comments but ignore http:// or https://
        if '//' in line and '://' not in line:
            parts = line.split('//')
            line = parts[0]
            # check if there's an earlier match (not robust for strings, but works for this file)
        out_lines.append(line.rstrip())
        
    with open(filename, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out_lines))

remove_py_comments('app.py')
remove_py_comments('detector.py')
remove_html_comments('index.html')
