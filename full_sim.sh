#!/usr/bin/sh
rm -f cache/*
[ -d cache ] || mkdir -p cache
[ -f cache/message.txt ] || echo Hello, World! > cache/message.txt

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

n=$(cat ec_params.txt | tail -n 2 | head -n 1)

for i in $( seq 1 $(($n)) )
do
	./main -T EC -M G -p ec_params.txt -k cache/key_$i || echo "["$i"] generating error" &
done

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	./main -T EC -M S -k cache/key_$i -s cache/sign_$i -m cache/message.txt || echo "["$i"] signing error" &
done

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	./main -T EC -M V -k cache/key_$i.pub -s cache/sign_$i -m cache/message.txt || echo "["$i"] verifying error" &
done
