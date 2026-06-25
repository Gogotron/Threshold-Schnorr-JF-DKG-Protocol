# Threshold-Schnorr JF-DKG Protocol

Within the context of our TER\*, a classmate and I studied and implemented the Joint Feldman Distributed Key Generation and Threshold Schnorr threshold signature scheme described by Gennaro *et al*[1].  
The protocols are implemented for finite fields (FF) and for elliptic curves (EC), and we simulate 5 parties running the protocol at a threshold of 2.

\*(Travail d'Étude et Recherche - Study and Research Work)  
[1] [Secure Distributed Key Generation for Discrete-Log Based Cryptosystems](https://doi.org/10.1007/3-540-48910-X_21)

## Compilation
```sh
make
```

## Usage
Both FF and EC groups are available in the `params` folder for 112 and 128 bit security levels.

For example:
```sh
group_type=EC security=112 ./full_sim.sh
```
or
```sh
group_type=FF security=128 ./full_sim.sh
```
etc.

## Generated files
The public and private keys of the parties can be found in the `cache` folder, along with the signed message and the signature produced by each party (all signatures are identical among the signing parties).
