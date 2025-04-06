#!/usr/bin/sh
rm -f cache/*
[ -d cache ] || mkdir -p cache
[ -f cache/message.txt ] || echo Hello, World! > cache/message.txt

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

for i in $( seq 1 $(($n)) )
do
	./main -T $group_type -M G -p "$params" -k cache/key_$i || echo "["$i"] generating error" &
done
wait

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	./main -T $group_type -M S -k cache/key_$i -s cache/sign_$i -m cache/message.txt || echo "["$i"] signing error" &
done
wait

mkdir -p netdata || exit 1
rm -f netdata/* || exit 1

for i in $( seq 1 $(($n)) )
do
	./main -T $group_type -M V -k cache/key_$i.pub -s cache/sign_$i -m cache/message.txt || echo "["$i"] verifying error" &
done
wait
