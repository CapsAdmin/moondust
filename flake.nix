{
  description = "moondust, an x86-64 assembler and JIT for LuaJIT";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.luajit
            pkgs.binutils # as, objdump, objcopy and nm for tests/encoding.lua and moondust.gas
            pkgs.gcc # C compiler for gas.dump_c
          ];
        };
      });
    };
}
