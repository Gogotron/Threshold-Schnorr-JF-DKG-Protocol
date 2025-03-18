#!/usr/bin/sh
rm -f cache/*
[ -d cache ] || mkdir -p cache
[ -f cache/message.txt ] || echo Hello, World! > cache/message.txt

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

n=$(cat ec_params.txt | tail -n 2 | head -n 1)

for i in $( seq 1 $(($n - 1)) )
do
	./main -T EC -M G -p ec_params.txt -k cache/key_$i > /dev/null &
done
{ time ./main -T EC -M G -p ec_params.txt -k cache/key_5; } 2>> benchmark.txt

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n - 1)) )
do
	./main -T EC -M S -k cache/key_$i -s cache/sign_$i -m cache/message.txt > /dev/null &
done

{ time ./main -T EC -M S -k cache/key_5 -s cache/sign_5 -m cache/message.txt; } 2>> benchmark.txt

sleep 12

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n - 1)) )
do
	./main -T EC -M V -k cache/key_$i.pub -s cache/sign_$i -m cache/message.txt > /dev/null &
done

{ time ./main -T EC -M V -k cache/key_5.pub -s cache/sign_5 -m cache/message.txt; } 2>> benchmark.txt
