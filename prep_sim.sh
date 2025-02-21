#!/usr/bin/sh
mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

# 9
#./main > /dev/null & ./main > /dev/null & ./main > /dev/null & ./main > /dev/null & ./main > /dev/null &
#./main > /dev/null & ./main > /dev/null & ./main > /dev/null & ./main > /dev/null &

# 4
#./main > /dev/null & ./main > /dev/null & ./main > /dev/null & ./main > /dev/null &

#./main & ./main & ./main & ./main &

n=$1
for i in $( seq 1 $(($n-1)) )
do
	./main > /dev/null &
done
