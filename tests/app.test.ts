import { Match, Template } from 'aws-cdk-lib/assertions';
import { spawnSync } from 'node:child_process';
import { describe, expect, test } from 'vitest';

import { createCdkApp } from '../src/app.js';
import { loadVpnConfig, type VpnConfig } from '../src/config.js';

const clientPublicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

function config(overrides: Record<string, string> = {}): VpnConfig {
  return loadVpnConfig({
    env: { AWS_REGION: 'eu-west-1', ...overrides },
    loadDotenv: false,
  });
}

function onlyResource(
  template: Template,
  type: string,
): [string, Record<string, unknown>] {
  const entries = Object.entries(template.findResources(type));
  expect(entries).toHaveLength(1);
  return entries[0] as [string, Record<string, unknown>];
}

describe('personal VPN CDK stack', () => {
  test('creates one minimal public network with UDP-only ingress', () => {
    const { stack } = createCdkApp(config(), clientPublicKey);
    const template = Template.fromStack(stack);
    const [vpcId] = onlyResource(template, 'AWS::EC2::VPC');
    const [subnetId] = onlyResource(template, 'AWS::EC2::Subnet');
    const [gatewayId] = onlyResource(template, 'AWS::EC2::InternetGateway');
    const [routeTableId] = onlyResource(template, 'AWS::EC2::RouteTable');

    template.hasResourceProperties('AWS::EC2::VPC', {
      CidrBlock: '10.0.0.0/28',
      EnableDnsHostnames: true,
      EnableDnsSupport: true,
      Tags: Match.arrayWith([{ Key: 'Project', Value: 'personal-aws-vpn' }]),
    });
    template.hasResourceProperties('AWS::EC2::Subnet', {
      CidrBlock: '10.0.0.0/28',
      MapPublicIpOnLaunch: true,
      VpcId: { Ref: vpcId },
    });
    template.hasResourceProperties('AWS::EC2::VPCGatewayAttachment', {
      InternetGatewayId: { Ref: gatewayId },
      VpcId: { Ref: vpcId },
    });
    template.hasResourceProperties('AWS::EC2::RouteTable', {
      VpcId: { Ref: vpcId },
    });
    template.hasResourceProperties('AWS::EC2::SubnetRouteTableAssociation', {
      RouteTableId: { Ref: routeTableId },
      SubnetId: { Ref: subnetId },
    });
    template.hasResourceProperties('AWS::EC2::Route', {
      DestinationCidrBlock: '0.0.0.0/0',
      GatewayId: { Ref: gatewayId },
      RouteTableId: { Ref: routeTableId },
    });
    template.hasResourceProperties('AWS::EC2::SecurityGroup', {
      GroupDescription: 'WireGuard UDP ingress and outbound internet access',
      SecurityGroupEgress: [
        {
          CidrIp: '0.0.0.0/0',
          IpProtocol: '-1',
        },
      ],
      SecurityGroupIngress: [
        {
          CidrIp: '0.0.0.0/0',
          Description: 'WireGuard UDP',
          FromPort: 51820,
          IpProtocol: 'udp',
          ToPort: 51820,
        },
      ],
      VpcId: { Ref: vpcId },
    });
  });

  test('creates one SSM-managed ARM64 AL2023 instance with hardened low-cost settings', () => {
    const { stack } = createCdkApp(config(), clientPublicKey);
    const template = Template.fromStack(stack);
    const [subnetId] = onlyResource(template, 'AWS::EC2::Subnet');
    const [securityGroupId] = onlyResource(template, 'AWS::EC2::SecurityGroup');
    const [roleId] = onlyResource(template, 'AWS::IAM::Role');
    const [profileId] = onlyResource(template, 'AWS::IAM::InstanceProfile');
    const [internetRouteId] = onlyResource(template, 'AWS::EC2::Route');
    const [routeAssociationId] = onlyResource(
      template,
      'AWS::EC2::SubnetRouteTableAssociation',
    );
    const [instanceId, instance] = onlyResource(template, 'AWS::EC2::Instance');

    template.hasResourceProperties('AWS::IAM::Role', {
      AssumeRolePolicyDocument: {
        Statement: [
          {
            Action: 'sts:AssumeRole',
            Effect: 'Allow',
            Principal: { Service: 'ec2.amazonaws.com' },
          },
        ],
        Version: '2012-10-17',
      },
      ManagedPolicyArns: [
        {
          'Fn::Join': [
            '',
            [
              'arn:',
              { Ref: 'AWS::Partition' },
              ':iam::aws:policy/AmazonSSMManagedInstanceCore',
            ],
          ],
        },
      ],
    });
    template.hasResourceProperties('AWS::IAM::InstanceProfile', {
      Roles: [{ Ref: roleId }],
    });
    template.hasResourceProperties('AWS::EC2::Instance', {
      BlockDeviceMappings: [
        {
          DeviceName: '/dev/xvda',
          Ebs: {
            DeleteOnTermination: true,
            Encrypted: true,
            VolumeSize: 8,
            VolumeType: 'gp3',
          },
        },
      ],
      IamInstanceProfile: { Ref: profileId },
      ImageId:
        '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64}}',
      InstanceType: 't4g.nano',
      MetadataOptions: {
        HttpEndpoint: 'enabled',
        HttpTokens: 'required',
      },
      Monitoring: false,
      NetworkInterfaces: [
        {
          AssociatePublicIpAddress: true,
          DeleteOnTermination: true,
          DeviceIndex: '0',
          GroupSet: [{ Ref: securityGroupId }],
          SubnetId: { Ref: subnetId },
        },
      ],
      SourceDestCheck: false,
      Tags: Match.arrayWith([
        { Key: 'Name', Value: 'personal-vpn-server' },
        { Key: 'Project', Value: 'personal-aws-vpn' },
      ]),
    });

    const properties = instance.Properties as Record<string, unknown>;
    expect(instance.DependsOn).toEqual(
      expect.arrayContaining([internetRouteId, routeAssociationId]),
    );
    const userData = properties.UserData as { 'Fn::Base64': string };
    expect(userData['Fn::Base64']).toContain(`PublicKey = ${clientPublicKey}`);
    expect(userData['Fn::Base64']).toContain(
      'systemctl enable --now amazon-ssm-agent',
    );

    template.hasOutput('InstanceId', { Value: { Ref: instanceId } });
    template.hasOutput('PublicIpAddress', {
      Value: { 'Fn::GetAtt': [instanceId, 'PublicIp'] },
    });
    template.hasOutput('WireGuardPort', { Value: '51820' });
    expect(Object.keys(template.toJSON().Outputs).sort()).toEqual([
      'InstanceId',
      'PublicIpAddress',
      'WireGuardPort',
    ]);
  });

  test('uses the first /28 of a larger configured VPC and emits no forbidden resources', () => {
    const { stack } = createCdkApp(
      config({
        VPN_VPC_CIDR: '192.168.100.0/24',
        VPN_INGRESS_CIDR: '203.0.113.0/24',
        VPN_WG_PORT: '41194',
      }),
      clientPublicKey,
    );
    const template = Template.fromStack(stack);

    template.hasResourceProperties('AWS::EC2::VPC', {
      CidrBlock: '192.168.100.0/24',
    });
    template.hasResourceProperties('AWS::EC2::Subnet', {
      CidrBlock: '192.168.100.0/28',
    });
    template.hasResourceProperties('AWS::EC2::SecurityGroup', {
      SecurityGroupIngress: [
        Match.objectLike({
          CidrIp: '203.0.113.0/24',
          FromPort: 41194,
          IpProtocol: 'udp',
          ToPort: 41194,
        }),
      ],
    });

    for (const forbiddenType of [
      'AWS::EC2::EIP',
      'AWS::EC2::FlowLog',
      'AWS::EC2::KeyPair',
      'AWS::EC2::NatGateway',
      'AWS::ElasticLoadBalancing::LoadBalancer',
      'AWS::ElasticLoadBalancingV2::LoadBalancer',
      'AWS::Logs::LogGroup',
    ]) {
      template.resourceCountIs(forbiddenType, 0);
    }
    expect(
      Object.values(template.findResources('AWS::EC2::Instance'))[0],
    ).not.toHaveProperty('Properties.KeyName');
    template.resourceCountIs('AWS::Budgets::Budget', 0);
  });

  test('adds only paired account-level monthly budget notifications', () => {
    const { stack } = createCdkApp(
      config({
        VPN_BUDGET_ALERT_EMAIL: 'owner@example.com',
        VPN_MONTHLY_BUDGET_USD: '12.50',
      }),
      clientPublicKey,
    );
    const template = Template.fromStack(stack);

    template.resourceCountIs('AWS::Budgets::Budget', 1);
    template.hasResourceProperties('AWS::Budgets::Budget', {
      Budget: {
        BudgetLimit: { Amount: 12.5, Unit: 'USD' },
        BudgetName: 'personal-vpn-monthly',
        BudgetType: 'COST',
        TimeUnit: 'MONTHLY',
      },
      NotificationsWithSubscribers: [
        {
          Notification: {
            ComparisonOperator: 'GREATER_THAN',
            NotificationType: 'ACTUAL',
            Threshold: 80,
            ThresholdType: 'PERCENTAGE',
          },
          Subscribers: [
            { Address: 'owner@example.com', SubscriptionType: 'EMAIL' },
          ],
        },
        {
          Notification: {
            ComparisonOperator: 'GREATER_THAN',
            NotificationType: 'FORECASTED',
            Threshold: 100,
            ThresholdType: 'PERCENTAGE',
          },
          Subscribers: [
            { Address: 'owner@example.com', SubscriptionType: 'EMAIL' },
          ],
        },
      ],
      ResourceTags: [{ Key: 'Project', Value: 'personal-aws-vpn' }],
    });
  });

  test('rejects an invalid injected public key before synthesis', () => {
    expect(() => createCdkApp(config(), '')).toThrow(
      'clientPublicKey must be a WireGuard public key',
    );
  });

  test.each([
    ['', 'must be set'],
    ['not-a-wireguard-key', 'must be a WireGuard public key'],
  ])(
    'bin/app rejects VPN_CLIENT_PUBLIC_KEY=%j with a corrective field-named error',
    (publicKey, correction) => {
      const result = spawnSync(
        process.execPath,
        ['--import', 'tsx', 'bin/app.ts'],
        {
          cwd: process.cwd(),
          encoding: 'utf8',
          env: {
            ...process.env,
            AWS_REGION: 'eu-west-1',
            VPN_CLIENT_PUBLIC_KEY: publicKey,
          },
        },
      );

      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain('VPN_CLIENT_PUBLIC_KEY');
      expect(result.stderr).toContain(correction);
    },
  );
});
