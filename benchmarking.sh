#!/usr/bin/bash
rm -f cache/*
[ -d cache ] || mkdir -p cache
[ -f cache/message.txt ] || echo Hello, World! > cache/message.txt

bench_file="benchmarks.csv"
traffic_file="traffic.csv"

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

group_type=${group_type:-FF}
security=${security:-112}

case $group_type in
	"FF")
		params="params/params_$security.txt"
		;;
	"EC")
		params="params/ec_params_$security.txt"
		;;
	*)
		exit 1
		;;
esac

n=$(cat "$params" | tail -n 2 | head -n 1)
t=$(cat "$params" | tail -n 1 | head -n 1)

for i in $( seq 1 $(($n)) )
do
	{
	out=$(/usr/bin/time -f '%U' ./main -T $group_type -M G -p $params -k cache/key_$i 2>&1 1> /dev/null)
	[ $? -eq 0 ] && 
		echo -e "$group_type\t$security\t$n\t$t\tG\t$out" >> "$bench_file"
	} &
done
wait

echo -e "$group_type\t$security\t$n\t$t\tG\tPRIV\t$(cd netdata; cat $(ls -1 * | grep -v broadcasts.txt) | wc -c)" \
	>> $traffic_file
echo -e "$group_type\t$security\t$n\t$t\tG\tBROAD\t$(cd netdata; cat broadcasts.txt | wc -c)" \
	>> $traffic_file


mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	{
	out=$(/usr/bin/time -f '%U' ./main -T $group_type -M S -k cache/key_$i -s cache/sign_$i -m cache/message.txt 2>&1 1> /dev/null)
	[ $? -eq 0 ] && 
		echo -e "$group_type\t$security\t$n\t$t\tS\t$out" >> "$bench_file"
	} &
done
wait

echo -e "$group_type\t$security\t$n\t$t\tS\tPRIV\t$(cd netdata; cat $(ls -1 * | grep -v broadcasts.txt) | wc -c)" \
	>> $traffic_file
echo -e "$group_type\t$security\t$n\t$t\tS\tBROAD\t$(cd netdata; cat broadcasts.txt | wc -c)" \
	>> $traffic_file

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	{
	out=$(/usr/bin/time -f '%U' ./main -T $group_type -M V -k cache/key_$i.pub -s cache/sign_$i -m cache/message.txt 2>&1 1> /dev/null)
	[ $? -eq 0 ] && 
		echo -e "$group_type\t$security\t$n\t$t\tV\t$out" >> "$bench_file"
	} &
done
wait
