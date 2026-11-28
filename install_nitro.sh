#!/bin/bash

sudo apt-get update
sudo apt-get -y install build-essential cmake python3 python3.12-venv docker.io

sudo systemctl start docker
sudo systemctl enable docker
sudo usermod -aG docker $(whoami)
sudo chmod 666 /var/run/docker.sock

sudo apt-get -y install linux-modules-extra-aws
git clone https://github.com/aws/aws-nitro-enclaves-cli.git
cd aws-nitro-enclaves-cli/
export NITRO_CLI_INSTALL_DIR=/
sudo make nitro-cli
sudo make vsock-proxy
sudo make NITRO_CLI_INSTALL_DIR=/ install
source /etc/profile.d/nitro-cli-env.sh
echo source /etc/profile.d/nitro-cli-env.sh >> ~/.bashrc
nitro-cli-config -i
sudo systemctl start nitro-enclaves-allocator.service
sudo systemctl enable nitro-enclaves-allocator.service
cat /etc/nitro_enclaves/allocator.yaml