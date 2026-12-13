using Azure.Provisioning.AppContainers;
using Azure.Provisioning.Storage;

var builder = DistributedApplication.CreateBuilder(args);

builder.AddAzureContainerAppEnvironment("aca-env");

var storage = builder.AddAzureStorage("storage")
    .RunAsEmulator()
    .ConfigureInfrastructure(infra =>
    {
        var resources = infra.GetProvisionableResources();
        var storageAccount = resources.OfType<StorageAccount>().Single();

        // Configure Blob CORS for direct browser/device E2EE uploads & downloads.
        var blobService = resources.OfType<BlobService>().FirstOrDefault();
        if (blobService is null)
        {
            blobService = new BlobService("blobService")
            {
                Parent = storageAccount
            };
            infra.Add(blobService);
        }

        blobService.CorsRules.Add(new StorageCorsRule
        {
            AllowedOrigins = ["*"],
            AllowedMethods =
            [
                CorsRuleAllowedMethod.Get,
                CorsRuleAllowedMethod.Put,
                CorsRuleAllowedMethod.Options,
                CorsRuleAllowedMethod.Head
            ],
            AllowedHeaders = ["*"],
            ExposedHeaders = ["*"],
            MaxAgeInSeconds = 3600
        });

        // Cloud lifecycle management backstop: delete blobs in ephemeral-blobs/ after 1 day
        // (complementing the relay's strict 2-hour BlobExpirationSweeper).
        var managementPolicy = new StorageAccountManagementPolicy("ephemeralBlobLifecycle")
        {
            Parent = storageAccount,
            Rules =
            [
                new ManagementPolicyRule
                {
                    Name = "delete-ephemeral-blobs",
                    IsEnabled = true,
                    RuleType = ManagementPolicyRuleType.Lifecycle,
                    Definition = new ManagementPolicyDefinition
                    {
                        Filters = new ManagementPolicyFilter
                        {
                            BlobTypes = ["blockBlob"],
                            PrefixMatch = ["ephemeral-blobs/"]
                        },
                        Actions = new ManagementPolicyAction
                        {
                            BaseBlob = new ManagementPolicyBaseBlob
                            {
                                Delete = new DateAfterModification
                                {
                                    DaysAfterModificationGreaterThan = 1f
                                }
                            }
                        }
                    }
                }
            ]
        };
        infra.Add(managementPolicy);
    });

var blobs = storage.AddBlobs("blobs");

builder.AddDotnetProject("relay", "../CloudRelay.Server/CloudRelay.Server.csproj")
    .WithReference(blobs)
    .WaitFor(blobs)
    .WithExternalHttpEndpoints()
    .WithEnvironment("Relay__BlobMaxAgeSeconds", "7200")
    .WithEnvironment("Blobs__ContainerName", "ephemeral-blobs")
    .WithEnvironment("Cors__AllowedOrigins__0", "*")
    .PublishAsAzureContainerApp((infra, app) =>
    {
        // Strictly 1 max replica so all in-memory WebSocket room peers connect to the same instance.
        // MinReplicas = 0 minimizes idle Azure cost within the free Consumption tier grant.
        app.Template.Scale.MinReplicas = 0;
        app.Template.Scale.MaxReplicas = 1;

        var container = app.Template.Containers.FirstOrDefault()?.Value;
        if (container is not null)
        {
            container.Resources.Cpu = 0.25;
            container.Resources.Memory = "0.5Gi";

            // Require developer API keys in Azure deployments (fail-closed until configured via manage-api-keys.ps1).
            // Deliberately do NOT emit an empty Relay__ApiKeyHashes env var here so out-of-band key updates survive redeploys.
            container.Env.Add(new ContainerAppEnvironmentVariable
            {
                Name = "Relay__RequireApiKey",
                Value = "true"
            });
        }
    });

builder.Build().Run();
