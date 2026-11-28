#!/bin/bash

workdir=$(pwd)

python3 -m venv .venv
source .venv/bin/activate
pip3 install -r requirements.txt
chmod -R 777 .

cd $workdir/LLCFeasible
patch -p1 < ../my-changes.patch
cd ./extern/PTEditor
make
sudo insmod module/pteditor.ko
cd $workdir/LLCFeasible
mkdir -p build && cd build
cmake ..
make

cd $workdir
chmod u+w .
chmod u+x ecdsa/ossl/run.sh ecdsa/ossl/openssl ecdsa/ossl/openssl_patched
sudo mkdir -p /usr/local/ssl
printf "openssl_conf = openssl_init\n\n[openssl_init]\n" | sudo tee /usr/local/ssl/openssl.cnf > /dev/null

## Set the performance governor for better results in the local environment
# for cpu in /sys/devices/system/cpu/cpu[0-9]*; do
#     echo performance | sudo tee $cpu/cpufreq/scaling_governor >/dev/null
# done
# echo "All CPUs set to performance governor."
