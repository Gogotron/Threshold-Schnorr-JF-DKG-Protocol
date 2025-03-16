#!/usr/bin/sh
rm -f key_* sign_*

touch message.txt

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

n=$1
for i in $( seq 1 $(($n)) )
do
	./main -T FF -M G -p params.txt -k key_$i || echo "["$i"] generating error" &
done

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

n=$1
for i in $( seq 1 $(($n)) )
do
	./main -T FF -M S -k key_$i -s sign_$i -m message.txt || echo "["$i"] signing error" &
done

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

n=$1
for i in $( seq 1 $(($n)) )
do
	./main -T FF -M V -k key_$i.pub -s sign_$i -m message.txt || echo "["$i"] verifying error" &
done
