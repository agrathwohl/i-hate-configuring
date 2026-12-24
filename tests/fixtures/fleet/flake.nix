{
  description = "Synthetic multi-host NixOS + nix-darwin + home-manager fleet fixture (offline, zero external inputs)";

  inputs = { };

  outputs = { self }:
    let
      mkFakeDrv = name: system:
        derivation {
          inherit name system;
          builder = "/bin/sh";
          args = [ "-c" "echo ${name} > $out" ];
        };

      mkNixos = name: system:
        let
          toplevel = mkFakeDrv "nixos-system-${name}" system;
        in
        {
          pkgs = {
            inherit system;
            stdenv.hostPlatform.system = system;
          };
          config = {
            nixpkgs.hostPlatform.system = system;
            system.build.toplevel = toplevel;
            system.stateVersion = "24.11";
            services.openssh.enable = true;
            services.openssh.settings.PasswordAuthentication = false;
            services.openssh.settings.PermitRootLogin = "no";
            networking.firewall.enable = true;
            nix.settings.trusted-users = [ "root" ];
            nix.settings.require-sigs = true;
            nix.settings.accept-flake-config = false;
          };
        };

      mkDarwin = name: system:
        let
          sysDrv = mkFakeDrv "darwin-system-${name}" system;
        in
        {
          pkgs = {
            inherit system;
            stdenv.hostPlatform.system = system;
          };
          system = sysDrv;
          config = {
            nixpkgs.hostPlatform.system = system;
            system.build.toplevel = sysDrv;
            system.stateVersion = 5;
            system.primaryUser = "alice";
            system.defaults.loginwindow.GuestEnabled = false;
            system.defaults.alf.globalstate = 1;
            nix.settings.trusted-users = [ "root" ];
            nix.settings.require-sigs = true;
            nix.settings.accept-flake-config = false;
          };
        };

      mkHome = name: system:
        {
          pkgs = {
            inherit system;
            stdenv.hostPlatform.system = system;
          };
          activationPackage = mkFakeDrv "home-manager-generation-${name}" system;
        };
    in
    {
      nixosConfigurations = {
        desktop = mkNixos "desktop" "x86_64-linux";
        pi = mkNixos "pi" "aarch64-linux";
        iso = mkNixos "iso" "x86_64-linux";
      };

      darwinConfigurations = {
        macbook = mkDarwin "macbook" "aarch64-darwin";
      };

      homeConfigurations = {
        "alice@desktop" = mkHome "alice-desktop" "x86_64-linux";
        "alice@macbook" = mkHome "alice-macbook" "aarch64-darwin";
        bob = mkHome "bob" "x86_64-linux";
      };
    };
}
