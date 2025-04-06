for $i in {1..10}
do 
	group_type=FF security=112 ./benchmarking.sh
	group_type=FF security=128 ./benchmarking.sh
	group_type=EC security=112 ./benchmarking.sh
	group_type=EC security=128 ./benchmarking.sh
done


cat params/params_112.txt | sed -z 's/5\n2\n/20\n8\n/' > temp
mv temp params/params_112.txt
cat params/params_128.txt | sed -z 's/5\n2\n/20\n8\n/' > temp
mv temp params/params_128.txt
cat params/ec_params_112.txt | sed -z 's/5\n2\n/20\n8\n/' > temp
mv temp params/ec_params_112.txt
cat params/ec_params_128.txt | sed -z 's/5\n2\n/20\n8\n/' > temp
mv temp params/ec_params_112.txt


for $i in {1..10}
do 
	group_type=FF security=112 ./benchmarking.sh
	group_type=FF security=128 ./benchmarking.sh
	group_type=EC security=112 ./benchmarking.sh
	group_type=EC security=128 ./benchmarking.sh
done


cat params/params_112.txt | sed -z 's/20\n8\n/50\n20\n/' > temp
mv temp params/params_112.txt
cat params/params_128.txt | sed -z 's/20\n8\n/50\n20\n/' > temp
mv temp params/params_128.txt
cat params/ec_params_112.txt | sed -z 's/20\n8\n/50\n20\n/' > temp
mv temp params/ec_params_112.txt
cat params/ec_params_128.txt | sed -z 's/20\n8\n/50\n20\n/' > temp
mv temp params/ec_params_112.txt


for $i in {1..10}
do 
	group_type=FF security=112 ./benchmarking.sh
	group_type=FF security=128 ./benchmarking.sh
	group_type=EC security=112 ./benchmarking.sh
	group_type=EC security=128 ./benchmarking.sh
done


cat params/params_112.txt | sed -z 's/50\n20\n/5\n2\n/' > temp
mv temp params/params_112.txt
cat params/params_128.txt | sed -z 's/50\n20\n/5\n2\n/' > temp
mv temp params/params_128.txt
cat params/ec_params_112.txt | sed -z 's/50\n20\n/5\n2\n/' > temp
mv temp params/ec_params_112.txt
cat params/ec_params_128.txt | sed -z 's/50\n20\n/5\n2\n/' > temp
mv temp params/ec_params_112.txt
