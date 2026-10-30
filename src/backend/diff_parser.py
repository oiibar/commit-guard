def hunk_start(header):
    # header looks like "@@ -0,0 +1,2 @@"
    plus_start=header.split()[2]
    start=plus_start[1:].split(",")[0]
    return int(start)

def added_lines(patch):
    result=[]
    current=0
    for line in patch.splitlines():
        if line.startswith("@@"):
            current=hunk_start(line)
        elif line.startswith("+"):
            result.append(current)
            current+=1
        elif line.startswith("-") or line.startswith("\\"):
            continue
        else:
            current+=1
    return result

def hunk_old_start(header):
    # header looks like "@@ -10,3 +10,4 @@"; returns 10
    minus_start=header.split()[1]
    return int(minus_start[1:].split(",")[0])

def deleted_lines(patch):
    """Line numbers in the OLD (pre-fix) file that the patch removes or replaces.

    These are the lines a fix commit changed, so a Semgrep alert raised on the
    pre-fix code at one of these lines is labelled a true positive.
    """
    result=[]
    current=0
    for line in patch.splitlines():
        if line.startswith("@@"):
            current=hunk_old_start(line)
        elif line.startswith("-"):
            result.append(current)
            current+=1
        elif line.startswith("+") or line.startswith("\\"):
            continue
        else:
            current+=1
    return result

def insertion_points(patch):
    """Old-file line numbers right before which a pure insertion happens.

    Fixes that only ADD lines (for example a new input check) delete nothing,
    so deleted_lines() is empty. We keep the old line that the new code was
    inserted after, so the labeller can optionally treat it as changed.
    """
    result=[]
    current=0
    prev_was_add=False
    for line in patch.splitlines():
        if line.startswith("@@"):
            current=hunk_old_start(line)
            prev_was_add=False
        elif line.startswith("+"):
            if not prev_was_add:
                result.append(max(current-1,1))
            prev_was_add=True
        elif line.startswith("-"):
            current+=1
            prev_was_add=False
        elif line.startswith("\\"):
            continue
        else:
            current+=1
            prev_was_add=False
    return result

if __name__=="__main__":
    example="@@ -0,0 +1 @@\n+# Diagrams\n\\ No newline at end of file"
    print(added_lines(example))