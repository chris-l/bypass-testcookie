#!/bin/bash

mitmdump -k -s bypass-testcookie.py --set use_method_override=true -v --mode reverse:$1
