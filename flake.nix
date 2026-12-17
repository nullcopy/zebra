{
  description = "Zebra deployment package";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      manifest = builtins.fromTOML (builtins.readFile ./zebrad/Cargo.toml);
    in
    {
      packages.x86_64-linux.zebra = pkgs.rustPlatform.buildRustPackage {
        pname = "zebra";
        inherit (manifest.package) version;
        src = pkgs.lib.cleanSource ./.;
        cargoHash = "sha256-1355polVQRE4CeBxcINJOhl5PXST/juVWpKNxbMaYb8=";

        cargoBuildFlags = [
          "-p"
          "zebrad"
        ];
        buildFeatures = [ "indexer" ];
        doCheck = false;

        nativeBuildInputs = [
          pkgs.pkg-config
          pkgs.protobuf
          pkgs.rustPlatform.bindgenHook
        ];
        buildInputs = [ pkgs.libgit2 ];
        env.PROTOC = "${pkgs.protobuf}/bin/protoc";

        meta.mainProgram = "zebrad";
      };
    };
}
