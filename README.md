# Threshold-Schnorr JF-DKG Protocol

## Compilation
```sh
make
```

## Usage
The protocoles are implemented for finite fields (FF) and for elliptic curves (EC), and groupes are available in the `params` folder for 112 and 128 bit security levels.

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
